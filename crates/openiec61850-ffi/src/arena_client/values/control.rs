//! Original-client control lease over shared Rust command, lifecycle and termination engines.
mod discovery;
mod engineering;
use super::Engineering;
use super::{
    ArenaState, BorrowedDataValues, BorrowedMmsRequest, BorrowedReadRequest,
    BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables, BorrowedWriteRequest,
    FAILED, Infallible, MmsOperation, MmsResponseLimits, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaValue, c_void, checkpoint,
    decode_read_response_borrowed_with_limits, decode_write_response_borrowed_with_limits, input,
    limits, output, ptr, slice, state, value,
};
use crate::arena_client::{
    MmsPhase, OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, layout,
};
pub use discovery::*;
pub use engineering::*;
use openiec61850_mms::{
    caller_ied::control::{
        CallerControlAttribute as A, CallerControlCommand, CallerControlLifecycle,
        CallerControlNumbers, CallerControlPhase as P, CallerControlReference,
        CallerControlStep as Step, CallerTerminationBinding, CommandTermination, ControlChecks,
        ControlModel, ControlOrigin,
    },
    variable_access::{
        BorrowedAccessResult, WriteResult,
        information_report::{InformationReportLimits, decode_information_report_borrowed},
        type_description::{TypeLimits, decode_response_borrowed},
    },
};

/// Explicit original-peer model and independently retained metadata responses.
/// No source peer/authentication or atomic model snapshot is inferred from these byte views.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlProfile {
    /// Observed ctlModel: 1 direct normal, 2 SBO normal, 3 direct enhanced, 4 SBO enhanced.
    pub model: u32,
    /// Complete Oper GetVariableAccessAttributes response PDU, required.
    pub operate: *const u8,
    /// Complete Oper PDU bytes.
    pub operate_length: usize,
    /// Complete SBOw metadata PDU, required only for model 4; otherwise zero/NULL.
    pub select: *const u8,
    /// Complete SBOw PDU bytes.
    pub select_length: usize,
    /// Optional complete Cancel metadata PDU; zero means no wire Cancel service.
    pub cancel: *const u8,
    /// Complete Cancel PDU bytes.
    pub cancel_length: usize,
    /// Exact nonempty declared normal SBO token for model 2; otherwise zero/NULL.
    pub token: *const u8,
    /// Token bytes, 1..=129 for model 2.
    pub token_length: usize,
}
/// Immutable command inputs, copied into checked schema-ordered service payloads at begin.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlCommand {
    /// Complete ctlVal, validated against each supplied service schema.
    pub value: OpenIec61850ArenaValue,
    /// Origin category, 0..=8.
    pub origin_category: u32,
    /// Origin identifier, at most 64 octets.
    pub origin: *const u8,
    /// Origin identifier octets.
    pub origin_length: usize,
    /// Explicit IEC UTC-time bytes; no wall clock is invented.
    pub timestamp: [u8; 8],
    /// Optional activation time present, 0/1.
    pub has_operate_at: u32,
    /// Optional activation UTC-time bytes, otherwise all zero.
    pub operate_at: [u8; 8],
    /// Test flag, 0/1.
    pub test: u32,
    /// Wire synchrocheck bit, 0/1.
    pub synchrocheck: u32,
    /// Wire interlock-check bit, 0/1.
    pub interlock: u32,
}
/// Per-session metadata/payload quotas and initial association command-number policy.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlConfig {
    /// First association sequence value, 0..=256; 256 means exhausted. Subsequent sessions
    /// must supply the current next number and cannot rewind the retained original sequence.
    pub next_number: u32,
    /// Complete retained Oper metadata PDU cap, 1..=client maximum_pdu; also bounds input schemas.
    pub maximum_schema_bytes: usize,
    /// Each immutable SBOw/Oper/Cancel encoded Data payload cap, 1..=client maximum_pdu.
    pub maximum_command_bytes: usize,
    /// Complete type depth, 1..=64.
    pub maximum_type_depth: usize,
    /// Complete type nodes, 1..=65536; arrays not expanded.
    pub maximum_type_nodes: usize,
    /// Complete termination report member count, 1..=1024, including unrelated members.
    pub maximum_report_members: usize,
}
/// Copied acknowledgement/termination ownership and conservative remote uncertainty.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaControlProgress {
    /// 1 Idle, 2 Selecting, 3 Selected, 4 Operating, 5 AwaitTermination, 6 Scheduled,
    /// 7 Canceling, 8 Complete, 9 Cancelled, 10 Failed.
    pub phase: u32,
    /// Observed model, 1..=4.
    pub model: u32,
    /// Original request pending, 0/1.
    pub has_pending: u32,
    /// Exact original ID when pending, otherwise zero.
    pub invoke_id: u32,
    /// ctlNum actually claimed by successful first queue admission, 0/1.
    pub number_claimed: u32,
    /// Candidate/reserved immutable ctlNum; reservation requires number_claimed=1.
    pub command_number: u32,
    /// Next association command number, 0..=256; 256 means exhausted.
    pub next_number: u32,
    /// Admitted selection without verified completion/cancel, 0/1.
    pub selection_possible: u32,
    /// Admitted Oper without verified terminal outcome/cancel, 0/1.
    pub outcome_possible: u32,
    /// 0 none, 1 positive enhanced termination, 2 negative LastApplError.
    pub termination: u32,
    /// Exact signed LastApplError when termination=2.
    pub error: i64,
    /// Exact signed additional cause when termination=2.
    pub additional_cause: i64,
    /// Scalar access denial present, 0/1.
    pub has_access_error: u32,
    /// Exact scalar access denial when present.
    pub access_error: i64,
    /// Original command or explicitly admitted Cancel deadline.
    pub deadline_ms: u64,
    /// Continuous original-peer engineering evidence attached, 0/1.
    pub guarded: u32,
}
pub(crate) struct Control {
    pub(crate) lifecycle: CallerControlLifecycle,
    model: ControlModel,
    name: [u8; 259],
    name_length: usize,
    origin: [u8; 64],
    origin_length: usize,
    category: u8,
    token: [u8; 129],
    token_length: usize,
    schema: &'static mut [u8],
    schema_length: usize,
    payload: &'static mut [u8],
    stride: usize,
    lengths: [usize; 3],
    types: TypeLimits,
    report_members: usize,
    deadline: u64,
    expired: bool,
    denied: Option<i64>,
    engineering: Option<Engineering>,
}
fn valid(config: OpenIec61850ArenaControlConfig, maximum: usize) -> bool {
    config.next_number <= 256
        && (1..=maximum).contains(&config.maximum_schema_bytes)
        && (1..=maximum).contains(&config.maximum_command_bytes)
        && (1..=64).contains(&config.maximum_type_depth)
        && (1..=65536).contains(&config.maximum_type_nodes)
        && (1..=1024).contains(&config.maximum_report_members)
}
fn progress(control: &Control, numbers: &CallerControlNumbers) -> OpenIec61850ArenaControlProgress {
    let recovery = control.lifecycle.recovery();
    let (termination, error, additional_cause) = match recovery.termination {
        None => (0, 0, 0),
        Some(CommandTermination::Success) => (1, 0, 0),
        Some(CommandTermination::Failure {
            error,
            additional_cause,
        }) => (2, error, additional_cause),
    };
    OpenIec61850ArenaControlProgress {
        phase: match recovery.phase {
            P::Idle => 1,
            P::Selecting => 2,
            P::Selected => 3,
            P::Operating => 4,
            P::AwaitTermination => 5,
            P::Scheduled => 6,
            P::Canceling => 7,
            P::Complete => 8,
            P::Cancelled => 9,
            P::Failed => 10,
        },
        model: match control.model {
            ControlModel::DirectNormal => 1,
            ControlModel::SboNormal => 2,
            ControlModel::DirectEnhanced => 3,
            ControlModel::SboEnhanced => 4,
        },
        has_pending: u32::from(recovery.pending.is_some()),
        invoke_id: recovery.pending.unwrap_or(0),
        number_claimed: u32::from(recovery.command_number.is_some()),
        command_number: u32::from(control.lifecycle.number()),
        next_number: numbers.next().map_or(256, u32::from),
        selection_possible: u32::from(recovery.selection_possible),
        outcome_possible: u32::from(recovery.outcome_possible),
        termination,
        error,
        additional_cause,
        has_access_error: u32::from(control.denied.is_some()),
        access_error: control.denied.unwrap_or(0),
        deadline_ms: control.deadline,
        guarded: u32::from(control.engineering.is_some()),
    }
}
pub(in crate::arena_client) fn control_current(state: &mut ArenaState, now: u64) -> bool {
    let Some(control) = &mut state.control else {
        return true;
    };
    if !engineering::check(control) {
        return false;
    }
    if now >= control.deadline
        && !matches!(
            control.lifecycle.recovery().phase,
            P::Complete | P::Cancelled | P::Failed
        )
    {
        control.lifecycle.fail();
        control.expired = true;
        return false;
    }
    true
}
fn tick(state: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(state, now, 0) != 0 {
        return state.terminal;
    }
    if state.control.is_none() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if control_current(state, now) {
        0
    } else {
        FAILED
    }
}
/// Query exact caller-region storage: retained Oper metadata plus three immutable service payloads.
/// # Safety
/// Aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaControlConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut layout) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !valid(config, client.maximum_pdu) || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(bytes) = config
        .maximum_command_bytes
        .checked_mul(3)
        .and_then(|n| n.checked_add(config.maximum_schema_bytes))
        .and_then(|n| n.checked_add(layout.bytes))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    layout.bytes = bytes;
    unsafe {
        out.write(layout);
    }
    0
}
/// Copy one immutable original-peer command/profile on an idle associated original client.
/// No request or ctlNum is consumed. Online metadata provenance/quiescence is application's
/// responsibility. Failed preparation may dirty unused private tail but never installs a lease.
/// # Safety
/// Exclusive initialized enlarged stable region; all readable name/profile/command byte
/// extents disjoint from the complete region. No input pointer is retained after this call.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Validate all immutable service payloads and original association owners before installing one lease."
)]
pub unsafe extern "C" fn openiec61850_arena_client_control_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaControlConfig,
    reference: *const u8,
    reference_length: usize,
    profile: OpenIec61850ArenaControlProfile,
    command: OpenIec61850ArenaControlCommand,
) -> i32 {
    if reference_length > 259
        || command.origin_category > 8
        || command.origin_length > 64
        || command.has_operate_at > 1
        || command.test > 1
        || command.synchrocheck > 1
        || command.interlock > 1
        || (command.has_operate_at == 0 && command.operate_at != [0; 8])
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(name) = (unsafe { input(arena, length, reference, reference_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(operate) = (unsafe { input(arena, length, profile.operate, profile.operate_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(select) = (unsafe { input(arena, length, profile.select, profile.select_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(cancel) = (unsafe { input(arena, length, profile.cancel, profile.cancel_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(token) = (unsafe { input(arena, length, profile.token, profile.token_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if state.settings.is_some()
        || state.control.is_some()
        || state.control_discovery.is_some()
        || state.journal.is_some()
        || state.rcb.is_some()
        || state.lcb.is_some()
        || state.names.is_some()
        || state.models.is_some()
        || state.directory.is_some()
        || state.download.is_some()
        || state.upload.is_some()
        || state.runner.phase() != MmsPhase::Associated
        || state.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !valid(config, state.maximum_pdu) || now_ms >= deadline_ms || deadline_ms > state.deadline {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(end) = config
        .maximum_command_bytes
        .checked_mul(3)
        .and_then(|n| n.checked_add(config.maximum_schema_bytes))
        .and_then(|n| n.checked_add(state.storage_end))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if end > length {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(state, now_ms, 0) != 0 {
        return state.terminal;
    }
    let framing = state
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    if framing.is_ended() || framing.pending_transmit_len() != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        prepare(
            arena,
            length,
            state,
            config,
            deadline_ms,
            PeerProfile {
                name,
                operate,
                select,
                cancel,
                token,
                model: profile.model,
            },
            command,
        )
    }
}
#[derive(Clone, Copy)]
struct PeerProfile<'a> {
    name: &'a [u8],
    operate: &'a [u8],
    select: &'a [u8],
    cancel: &'a [u8],
    token: &'a [u8],
    model: u32,
}
#[allow(
    clippy::too_many_lines,
    reason = "One original-peer profile builds all immutable payloads before publishing the control lease."
)]
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit validated region, original owner, profile, command and quotas."
)]
unsafe fn prepare(
    arena: *mut c_void,
    length: usize,
    state: &mut ArenaState,
    config: OpenIec61850ArenaControlConfig,
    deadline_ms: u64,
    profile: PeerProfile<'_>,
    command: OpenIec61850ArenaControlCommand,
) -> i32 {
    let PeerProfile {
        name,
        operate,
        select,
        cancel,
        token,
        model: wire_model,
    } = profile;
    if name.len() > 259
        || command.origin_category > 8
        || command.origin_length > 64
        || command.has_operate_at > 1
        || command.test > 1
        || command.synchrocheck > 1
        || command.interlock > 1
        || (command.has_operate_at == 0 && command.operate_at != [0; 8])
        || !valid(config, state.maximum_pdu)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if state.runner.phase() != MmsPhase::Associated || state.runner.pending_count() != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(text) = core::str::from_utf8(name) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(reference) = CallerControlReference::new(text) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(origin) = (unsafe { input(arena, length, command.origin, command.origin_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(model) = ControlModel::from_wire(i64::from(wire_model)) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if (model == ControlModel::SboNormal && (token.is_empty() || token.len() > 129))
        || (model != ControlModel::SboNormal && !token.is_empty())
        || (model != ControlModel::SboEnhanced && !select.is_empty())
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok(candidate) = CallerControlNumbers::new(u16::try_from(config.next_number).unwrap_or(256))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let numbers = state.control_numbers.as_ref().unwrap_or(&candidate);
    if numbers.next().map_or(256, u32::from) != config.next_number {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(lifecycle) = CallerControlLifecycle::new(
        model,
        command.has_operate_at == 1 && command.operate_at != [0; 8],
        numbers,
    ) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let bounds = limits(state);
    let types = TypeLimits {
        max_pdu_size: config.maximum_schema_bytes,
        max_depth: config.maximum_type_depth,
        max_nodes: config.maximum_type_nodes,
        ..TypeLimits::default()
    };
    let Ok((_, schema)) = decode_response_borrowed(operate, types) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(value) = (unsafe { value(arena, length, command.value, bounds.data) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let command = CallerControlCommand {
        value,
        origin: ControlOrigin {
            category: u8::try_from(command.origin_category).unwrap_or(0),
            identifier: origin,
        },
        timestamp: command.timestamp,
        operate_at: (command.has_operate_at == 1).then_some(command.operate_at),
        test: command.test == 1,
        checks: ControlChecks::new(command.synchrocheck == 1, command.interlock == 1),
    };
    for attribute in [
        A::Operate,
        if model == ControlModel::SboNormal {
            A::Select
        } else {
            A::SelectWithValue
        },
        A::Cancel,
    ] {
        if reference
            .attribute_into(attribute, bounds.max_identifier_length, state.item)
            .is_err()
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
    }
    let payload = unsafe {
        slice::from_raw_parts_mut(
            arena
                .cast::<u8>()
                .add(state.storage_end + config.maximum_schema_bytes),
            config.maximum_command_bytes * 3,
        )
    };
    let mut lengths = [0; 3];
    for (index, attribute, source) in [
        (0, A::Operate, operate),
        (1, A::SelectWithValue, select),
        (2, A::Cancel, cancel),
    ] {
        if index == 1 && model != ControlModel::SboEnhanced || index == 2 && source.is_empty() {
            continue;
        }
        let Ok((_, attributes)) = decode_response_borrowed(source, types) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        let bank = &mut payload
            [index * config.maximum_command_bytes..(index + 1) * config.maximum_command_bytes];
        let Ok(prepared) = command.payload_into(
            attribute,
            attributes.description,
            lifecycle.number(),
            false,
            types,
            bounds.data,
            bank,
        ) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        let Some(bytes) = super::encoded_data_size(prepared.value(), bounds.data).ok() else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        lengths[index] = bytes;
    }
    let _ = schema; // Complete Oper decoding precedes all private-tail writes.
    let storage = unsafe {
        slice::from_raw_parts_mut(
            arena.cast::<u8>().add(state.storage_end),
            config.maximum_schema_bytes,
        )
    };
    storage[..operate.len()].copy_from_slice(operate);
    let mut copied_name = [0; 259];
    copied_name[..name.len()].copy_from_slice(name);
    let mut copied_origin = [0; 64];
    copied_origin[..origin.len()].copy_from_slice(origin);
    let mut copied_token = [0; 129];
    copied_token[..token.len()].copy_from_slice(token);
    if state.control_numbers.is_none() {
        state.control_numbers = Some(candidate);
    }
    state.control = Some(Control {
        lifecycle,
        model,
        name: copied_name,
        name_length: name.len(),
        origin: copied_origin,
        origin_length: origin.len(),
        category: command.origin.category,
        token: copied_token,
        token_length: token.len(),
        schema: storage,
        schema_length: operate.len(),
        payload,
        stride: config.maximum_command_bytes,
        lengths,
        types,
        report_members: config.maximum_report_members,
        deadline: deadline_ms,
        expired: false,
        denied: None,
        engineering: None,
    });
    0
}
/// Queue command 1 Select, 2 Operate or 3 Cancel, with exact original ID. Select/Operate
/// require deadline_ms=0 and use the fixed deadline; Cancel supplies an explicit cleanup deadline.
/// ctlNum is consumed only by first successful queue admission, never wrapped or refunded.
/// # Safety
/// Exclusive control lease; aligned progress disjoint from complete region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Complete original request preflight and recovery commit remain visible in one C boundary."
)]
pub unsafe extern "C" fn openiec61850_arena_client_control_command(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    command: u32,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) || !(1..=3).contains(&command) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(state, now_ms, 0) != 0 {
        return state.terminal;
    }
    if command != 3 {
        let status = tick(state, now_ms);
        if status != 0 {
            return status;
        }
    }
    if command != 3 && deadline_ms != 0
        || command == 3 && (now_ms >= deadline_ms || deadline_ms > state.deadline)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let bounds = limits(state);
    let (Some(control), Some(numbers)) = (&mut state.control, &mut state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let step = match command {
        1 => Step::Select,
        2 => Step::Operate,
        _ => Step::Cancel,
    };
    if !engineering::check(control) {
        return FAILED;
    }
    if control
        .lifecycle
        .preflight::<Infallible>(step, numbers)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let (attribute, index) = match step {
        Step::Select if control.model == ControlModel::SboNormal => (A::Select, 1),
        Step::Select => (A::SelectWithValue, 1),
        Step::Operate => (A::Operate, 0),
        Step::Cancel => (A::Cancel, 2),
    };
    if attribute != A::Select && control.lengths[index] == 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(reference) = core::str::from_utf8(&control.name[..control.name_length])
        .ok()
        .and_then(|n| CallerControlReference::new(n).ok())
        .ok_or(())
    else {
        return FAILED;
    };
    let Ok(mapped) = reference.attribute_into(attribute, bounds.max_identifier_length, state.item)
    else {
        return FAILED;
    };
    let variables = [BorrowedVariableSpecification {
        name: mapped.object_name(),
        alternate_access: None,
    }];
    let values;
    let request = if attribute == A::Select {
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables,
            )),
        })
    } else {
        let offset = index * control.stride;
        let Ok(data) = super::decode_data_borrowed_with_limits(
            &control.payload[offset..offset + control.lengths[index]],
            bounds.data,
        ) else {
            return FAILED;
        };
        values = [data];
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables,
            )),
            values: BorrowedDataValues::from_slice(&values),
        })
    };
    let deadline = if command == 3 {
        deadline_ms
    } else {
        control.deadline
    };
    if state
        .runner
        .queue::<Infallible>(id, deadline, request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    control.deadline = deadline;
    if control
        .lifecycle
        .admitted::<Infallible>(step, id, numbers)
        .is_err()
    {
        state.terminal = FAILED;
        return FAILED;
    }
    let current = engineering::check(control);
    unsafe {
        out.write(progress(control, numbers));
    }
    if current { 0 } else { FAILED }
}
/// Accept only the exact original scalar service ACK/token; enhanced Write success is
/// not termination. Shape/ID refusal retains DATA/ID; definitive denial/token mismatch fails.
/// Confirmed negative responses use the ordinary correlated take_negative API.
/// # Safety
/// Exclusive lease; aligned output disjoint from region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Complete original request preflight and recovery commit remain visible in one C boundary."
)]
pub unsafe extern "C" fn openiec61850_arena_client_control_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(state, now_ms);
    if status != 0 {
        return status;
    }
    if !state.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = limits(state);
    let (Some(control), Some(numbers)) = (&mut state.control, &state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let recovery = control.lifecycle.recovery();
    if !matches!(recovery.phase, P::Selecting | P::Operating | P::Canceling) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(id) = recovery.pending else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if state.runner.response_invoke_id::<Infallible>() != Ok(id) {
        return FAILED;
    }
    let Some(payload) = state.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let selecting = recovery.phase == P::Selecting && control.model == ControlModel::SboNormal;
    let accepted = if selecting {
        if state.runner.pending_operation(id)
            != Some(MmsOperation::Read {
                expected_count: Some(1),
            })
        {
            return FAILED;
        }
        let Ok((_, results)) = decode_read_response_borrowed_with_limits(payload, bounds) else {
            return FAILED;
        };
        if results.iter().len() != 1 {
            return FAILED;
        }
        match results.iter().next() {
            Some(BorrowedAccessResult::Success(super::BorrowedData::VisibleString(token))) => {
                token == &control.token[..control.token_length]
            }
            Some(BorrowedAccessResult::Failure(code)) => {
                control.denied = Some(code);
                false
            }
            _ => return FAILED,
        }
    } else {
        if state.runner.pending_operation(id) != Some(MmsOperation::Write { expected_count: 1 }) {
            return FAILED;
        }
        let Ok((_, results)) = decode_write_response_borrowed_with_limits(payload, bounds) else {
            return FAILED;
        };
        if results.iter().len() != 1 {
            return FAILED;
        }
        match results.iter().next() {
            Some(WriteResult::Success) => true,
            Some(WriteResult::Failure(code)) => {
                control.denied = Some(code);
                false
            }
            _ => return FAILED,
        }
    };
    if !engineering::check(control) {
        return FAILED;
    }
    if state
        .runner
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
    let result = if accepted {
        control
            .lifecycle
            .accept_success::<Infallible>(id)
            .map(|_| ())
    } else {
        control.lifecycle.negative::<Infallible>(id)
    };
    if result.is_err() {
        state.terminal = FAILED;
        return FAILED;
    }
    state.awaiting_data = false;
    let current = engineering::check(control);
    unsafe {
        out.write(progress(control, numbers));
    }
    if accepted && current { 0 } else { FAILED }
}
/// Correlate enhanced InformationReport against original Oper schema/object/origin/ctlNum.
/// Early termination retains the original pending Oper ACK; conflicts fail without retiring it.
/// DATA remains held for explicit report routing/discard, including unrelated reports.
/// # Safety
/// Exclusive lease; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_termination(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(state, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = limits(state);
    let (Some(control), Some(numbers)) = (&mut state.control, &state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let recovery = control.lifecycle.recovery();
    if !state.awaiting_data
        || !matches!(
            control.model,
            ControlModel::DirectEnhanced | ControlModel::SboEnhanced
        )
        || !matches!(recovery.phase, P::Operating | P::AwaitTermination)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = state.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok(report) = decode_information_report_borrowed(
        payload,
        InformationReportLimits {
            max_pdu_size: state.maximum_pdu,
            variables: openiec61850_mms::variable_access::VariableAccessLimits {
                max_items: control.report_members,
                ..bounds
            },
        },
    ) else {
        return FAILED;
    };
    let Ok((_, schema)) =
        decode_response_borrowed(&control.schema[..control.schema_length], control.types)
    else {
        return FAILED;
    };
    let Some(reference) = core::str::from_utf8(&control.name[..control.name_length])
        .ok()
        .and_then(|s| CallerControlReference::new(s).ok())
    else {
        return FAILED;
    };
    let Ok(oper) = reference.attribute_into(A::Operate, bounds.max_identifier_length, state.item)
    else {
        return FAILED;
    };
    let Ok(binding) = CallerTerminationBinding::new(
        oper.object_name(),
        schema.description,
        ControlOrigin {
            category: control.category,
            identifier: &control.origin[..control.origin_length],
        },
        control.lifecycle.number(),
        control.types,
        bounds.data,
    ) else {
        return FAILED;
    };
    let result = binding.correlate(report);
    if !engineering::check(control) {
        return FAILED;
    }
    let accepted = match result {
        Ok(Some(result)) => control.lifecycle.termination::<Infallible>(result).is_ok(),
        Ok(None) => true,
        Err(_) => {
            control.lifecycle.fail();
            false
        }
    };
    unsafe {
        out.write(progress(control, numbers));
    }
    if accepted { 0 } else { FAILED }
}
/// Copy local history, without polling or claiming remote completion.
/// # Safety
/// Exclusive lease; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (Some(control), Some(numbers)) = (&mut state.control, &state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let current = engineering::check(control);
    unsafe {
        out.write(progress(control, numbers));
    }
    if current { 0 } else { FAILED }
}
/// Acknowledge an independently reconciled normal scheduled outcome; no wire command/I/O.
/// # Safety
/// Exclusive lease; aligned output disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_scheduled_complete(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (Some(control), Some(numbers)) = (&mut state.control, &state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !engineering::check(control) {
        return FAILED;
    }
    if control
        .lifecycle
        .acknowledge_scheduled_outcome::<Infallible>()
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        out.write(progress(control, numbers));
    }
    0
}
fn abandon(state: &mut ArenaState) -> i32 {
    let Some(control) = &mut state.control else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    control.lifecycle.fail();
    if let Some(id) = control.lifecycle.recovery().pending {
        if state.runner.pending_operation(id).is_some()
            && state.runner.cancel::<Infallible>(id).is_err()
        {
            return FAILED;
        }
        control.lifecycle.retired(id);
    }
    0
}
/// Abandon only local ownership; never sends wire Cancel, replays, refunds ctlNum or rolls back.
/// # Safety
/// Exclusive lease; aligned output disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_abandon(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = abandon(state);
    if status != 0 {
        return status;
    }
    let (Some(control), Some(numbers)) = (&state.control, &state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(control, numbers));
    }
    0
}
/// Release storage only without pending/possible effects, or explicitly abandon=1. The
/// original association ctlNum sequence remains advanced. Reconcile/close uncertain transport.
/// # Safety
/// Exclusive lease; abandon 0/1; aligned output disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_end(
    arena: *mut c_void,
    length: usize,
    abandon_requested: u32,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if abandon_requested > 1 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(control) = &state.control else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let recovery = control.lifecycle.recovery();
    if abandon_requested == 0
        && (recovery.pending.is_some() || recovery.selection_possible || recovery.outcome_possible)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if abandon_requested == 1 {
        let status = abandon(state);
        if status != 0 {
            return status;
        }
    }
    let (Some(control), Some(numbers)) = (&state.control, &state.control_numbers) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(control, numbers));
    }
    state.control = None;
    0
}
