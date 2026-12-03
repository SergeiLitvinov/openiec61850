//! Read-only original-association control model/schema capture and direct ownership handoff.
use super::{
    A, BorrowedMmsRequest, BorrowedReadRequest, BorrowedVariableAccess,
    BorrowedVariableSpecification, BorrowedVariables, ControlModel, Engineering, FAILED,
    Infallible, MmsOperation, MmsPhase, MmsResponseLimits, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaClientConfig,
    OpenIec61850ArenaClientLayout, OpenIec61850ArenaControlCommand, OpenIec61850ArenaControlConfig,
    OpenIec61850ArenaControlProgress, PeerProfile, c_void, checkpoint,
    decode_read_response_borrowed_with_limits, decode_response_borrowed, input, limits, output,
    prepare, progress, ptr, slice, state, valid,
};
use openiec61850_mms::{
    caller_ied::control::{CallerControlReference, validate_control_schema},
    variable_access::{BorrowedAccessResult, type_description::TypeLimits},
};
/// Fixed original capture and immutable-command budgets; capture sends no control mutation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlDiscoveryConfig {
    /// Eventual control preparation quotas and explicit original association number policy.
    pub control: OpenIec61850ArenaControlConfig,
    /// Query optional CO.Cancel metadata, 0/1.
    pub discover_cancel: u32,
    /// Aggregate complete retained schema PDU cap, 1..=3*maximum_schema_bytes.
    pub maximum_retained_bytes: usize,
}
/// Complete-only profile capture accounting; no remote atomicity or ownership claim.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaControlDiscoveryProgress {
    /// 1 Model, 2 Operate, 3 SBOw, 4 Cancel, 5 Complete, 6 Failed.
    pub phase: u32,
    /// Model observed successfully, 0/1.
    pub has_model: u32,
    /// Observed ctlModel 1..=4 when available, otherwise zero.
    pub model: u32,
    /// Exact original request owned, 0/1.
    pub has_pending: u32,
    /// Owned ID when pending, otherwise zero.
    pub invoke_id: u32,
    /// Complete validated schema PDU bytes retained across all queried services.
    pub retained_bytes: usize,
    /// Whole requested profile captured and not revoked, 0/1.
    pub published: u32,
    /// Continuous external engineering evidence attached, 0/1.
    pub guarded: u32,
    /// Original access denial available, 0/1.
    pub has_access_error: u32,
    /// Exact signed original access denial when present.
    pub access_error: i64,
    /// Original capture deadline; independent from subsequent command deadline.
    pub deadline_ms: u64,
}
pub(crate) struct ControlDiscovery {
    pub(super) phase: u32,
    pub(crate) pending: Option<u32>,
    pub(super) engineering: Option<Engineering>,
    name: [u8; 259],
    name_length: usize,
    config: OpenIec61850ArenaControlDiscoveryConfig,
    bytes: &'static mut [u8],
    lengths: [usize; 3],
    model: Option<u32>,
    deadline: u64,
    revoked: bool,
    denied: Option<i64>,
}
impl ControlDiscovery {
    pub(super) fn check(&mut self, now: u64) -> bool {
        if self.revoked {
            return false;
        }
        if !self.engineering.as_ref().is_none_or(Engineering::current)
            || (now >= self.deadline && !matches!(self.phase, 5 | 6))
        {
            self.phase = 6;
            self.revoked = true;
            return false;
        }
        true
    }
    pub(crate) fn negative(&mut self, id: u32) {
        if self.pending == Some(id) {
            self.pending = None;
            self.phase = 6;
        }
    }
    fn progress(&self) -> OpenIec61850ArenaControlDiscoveryProgress {
        OpenIec61850ArenaControlDiscoveryProgress {
            phase: self.phase,
            has_model: u32::from(self.model.is_some()),
            model: self.model.unwrap_or(0),
            has_pending: u32::from(self.pending.is_some()),
            invoke_id: self.pending.unwrap_or(0),
            retained_bytes: self.lengths.iter().sum(),
            published: u32::from(self.phase == 5 && !self.revoked),
            guarded: u32::from(self.engineering.is_some()),
            has_access_error: u32::from(self.denied.is_some()),
            access_error: self.denied.unwrap_or(0),
            deadline_ms: self.deadline,
        }
    }
}
fn valid_config(config: OpenIec61850ArenaControlDiscoveryConfig, maximum: usize) -> bool {
    valid(config.control, maximum)
        && config.discover_cancel <= 1
        && config
            .control
            .maximum_schema_bytes
            .checked_mul(3)
            .is_some_and(|n| (1..=n).contains(&config.maximum_retained_bytes))
}
/// Reserve complete control storage plus three independent bounded discovery schema banks.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaControlDiscoveryConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) || !valid_config(config, client.maximum_pdu) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut layout = OpenIec61850ArenaClientLayout::default();
    let status = unsafe {
        super::openiec61850_arena_client_control_layout(client, config.control, &raw mut layout)
    };
    if status != 0 {
        return status;
    }
    let Some(end) = config
        .control
        .maximum_schema_bytes
        .checked_mul(3)
        .and_then(|n| layout.bytes.checked_add(n))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    layout.bytes = end;
    unsafe {
        out.write(layout);
    }
    0
}
/// Copy one control-object reference and reserve an exclusive idle original association.
/// No request, selection or ctlNum consumption. Attach engineering before calling next.
/// # Safety
/// Exclusive initialized enlarged stable region; readable name disjoint from full region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaControlDiscoveryConfig,
    name: *const u8,
    name_length: usize,
) -> i32 {
    if name_length > 259 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(name) = (unsafe { input(arena, length, name, name_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(reference) = core::str::from_utf8(name)
        .ok()
        .and_then(|s| CallerControlReference::new(s).ok())
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if owner.settings.is_some()
        || owner.control.is_some()
        || owner.control_discovery.is_some()
        || owner.journal.is_some()
        || owner.rcb.is_some()
        || owner.lcb.is_some()
        || owner.names.is_some()
        || owner.models.is_some()
        || owner.directory.is_some()
        || owner.download.is_some()
        || owner.upload.is_some()
        || owner.runner.phase() != MmsPhase::Associated
        || owner.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !valid_config(config, owner.maximum_pdu)
        || now_ms >= deadline_ms
        || deadline_ms > owner.deadline
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(start) = config
        .control
        .maximum_command_bytes
        .checked_mul(3)
        .and_then(|n| n.checked_add(config.control.maximum_schema_bytes))
        .and_then(|n| n.checked_add(owner.storage_end))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(end) = config
        .control
        .maximum_schema_bytes
        .checked_mul(3)
        .and_then(|n| start.checked_add(n))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if end > length {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(owner, now_ms, 0) != 0 {
        return owner.terminal;
    }
    let framing = owner
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    if framing.is_ended() || framing.pending_transmit_len() != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = limits(owner);
    if reference
        .attribute_into(A::Model, bounds.max_identifier_length, owner.item)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut copied = [0; 259];
    copied[..name.len()].copy_from_slice(name);
    owner.control_discovery = Some(ControlDiscovery {
        phase: 1,
        pending: None,
        engineering: None,
        name: copied,
        name_length: name.len(),
        config,
        bytes: unsafe { slice::from_raw_parts_mut(arena.cast::<u8>().add(start), end - start) },
        lengths: [0; 3],
        model: None,
        deadline: deadline_ms,
        revoked: false,
        denied: None,
    });
    0
}
/// Queue next CF.ctlModel Read or CO.Oper/SBOw/optional Cancel metadata, with exact caller ID.
/// No normal SBO selection is used for discovery. Queue refusal preserves cursor and ctlNum.
/// # Safety
/// Exclusive discovery; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(owner, now_ms, 0) != 0 {
        return owner.terminal;
    }
    let bounds = limits(owner);
    let Some(discovery) = &mut owner.control_discovery else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !discovery.check(now_ms) {
        return FAILED;
    }
    if discovery.pending.is_some() || matches!(discovery.phase, 5 | 6) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let attribute = match discovery.phase {
        1 => A::Model,
        2 => A::Operate,
        3 => A::SelectWithValue,
        _ => A::Cancel,
    };
    let Some(reference) = core::str::from_utf8(&discovery.name[..discovery.name_length])
        .ok()
        .and_then(|n| CallerControlReference::new(n).ok())
    else {
        return FAILED;
    };
    let Ok(mapped) = reference.attribute_into(attribute, bounds.max_identifier_length, owner.item)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let variables = [BorrowedVariableSpecification {
        name: mapped.object_name(),
        alternate_access: None,
    }];
    let types = types(discovery.config.control);
    let request = if discovery.phase == 1 {
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables,
            )),
        })
    } else {
        BorrowedMmsRequest::GetVariableAccessAttributes {
            name: mapped.object_name(),
            limits: types,
        }
    };
    if owner
        .runner
        .queue::<Infallible>(id, discovery.deadline, request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    discovery.pending = Some(id);
    let current = discovery.check(now_ms);
    unsafe {
        out.write(discovery.progress());
    }
    if current { 0 } else { FAILED }
}
fn types(config: OpenIec61850ArenaControlConfig) -> TypeLimits {
    TypeLimits {
        max_pdu_size: config.maximum_schema_bytes,
        max_depth: config.maximum_type_depth,
        max_nodes: config.maximum_type_nodes,
        ..TypeLimits::default()
    }
}
/// Retain one exact original response after complete schema/aggregate-budget/source validation.
/// Shape/ID/capacity refusals preserve DATA/ID; definitive model/access refusal fails capture.
/// Negative replies use take_negative and retain exact original recovery ownership.
/// # Safety
/// Exclusive discovery; aligned output disjoint from complete region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Preflight original scalar/schema, all quotas and source before retaining/retiring."
)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(owner, now_ms, 0) != 0 {
        return owner.terminal;
    }
    if !owner.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = limits(owner);
    let Some(discovery) = &mut owner.control_discovery else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !discovery.check(now_ms) {
        return FAILED;
    }
    if matches!(discovery.phase, 5 | 6) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(id) = discovery.pending else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if owner.runner.response_invoke_id::<Infallible>() != Ok(id) {
        return FAILED;
    }
    let Some(payload) = owner.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut definitive = false;
    let mut model = None;
    let mut retained = 0;
    if discovery.phase == 1 {
        if owner.runner.pending_operation(id)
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
            Some(BorrowedAccessResult::Success(super::super::BorrowedData::Integer(value))) => {
                model = ControlModel::from_wire(value)
                    .ok()
                    .and_then(|_| u32::try_from(value).ok());
                definitive = model.is_none();
            }
            Some(BorrowedAccessResult::Failure(code)) => {
                discovery.denied = Some(code);
                definitive = true;
            }
            _ => return FAILED,
        }
    } else {
        if owner.runner.pending_operation(id) != Some(MmsOperation::GetVariableAccessAttributes) {
            return FAILED;
        }
        let Ok((_, attributes)) =
            decode_response_borrowed(payload, types(discovery.config.control))
        else {
            return FAILED;
        };
        if validate_control_schema(
            attributes.description,
            types(discovery.config.control),
            bounds.data,
        )
        .is_err()
        {
            return FAILED;
        }
        if payload.len() > discovery.config.control.maximum_schema_bytes
            || discovery
                .lengths
                .iter()
                .sum::<usize>()
                .checked_add(payload.len())
                .is_none_or(|n| n > discovery.config.maximum_retained_bytes)
        {
            return FAILED;
        }
        retained = payload.len();
    }
    if !discovery.check(now_ms) {
        return FAILED;
    }
    if owner
        .runner
        .accept_response::<Infallible>(
            now_ms,
            MmsResponseLimits {
                variables: bounds,
                types: types(discovery.config.control),
                ..MmsResponseLimits::default()
            },
        )
        .is_err()
    {
        return FAILED;
    }
    discovery.pending = None;
    if definitive {
        discovery.phase = 6;
    } else {
        if let Some(model) = model {
            discovery.model = Some(model);
        }
        if retained != 0 {
            let Some(payload) = owner.runner.runner().received_payload() else {
                owner.terminal = FAILED;
                return FAILED;
            };
            let index = match discovery.phase {
                2 => 0,
                3 => 1,
                _ => 2,
            };
            let offset = index * discovery.config.control.maximum_schema_bytes;
            discovery.bytes[offset..offset + retained].copy_from_slice(payload);
            discovery.lengths[index] = retained;
        }
        discovery.phase = match discovery.phase {
            1 => 2,
            2 if discovery.model == Some(4) => 3,
            2 | 3 if discovery.config.discover_cancel == 1 => 4,
            _ => 5,
        };
    }
    owner.awaiting_data = false;
    let current = discovery.check(now_ms);
    unsafe {
        out.write(discovery.progress());
    }
    if current && !definitive { 0 } else { FAILED }
}
/// Prepare an immutable command directly from the complete original-client capture. Transfer
/// the same continuous evidence; no schema/model detach or pointer escape. Refusal retains
/// discovery unless a successful handoff then observes revocation (Failed control owns recovery).
/// # Safety
/// Exclusive original enlarged region; command/token extents and aligned output disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_into_control(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    command: OpenIec61850ArenaControlCommand,
    token: *const u8,
    token_length: usize,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(token) = (unsafe { input(arena, length, token, token_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(owner, now_ms, 0) != 0 {
        return owner.terminal;
    }
    if now_ms >= deadline_ms || deadline_ms > owner.deadline {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(mut discovery) = owner.control_discovery.take() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !discovery.check(now_ms) {
        owner.control_discovery = Some(discovery);
        return FAILED;
    }
    if discovery.phase != 5 || discovery.pending.is_some() {
        owner.control_discovery = Some(discovery);
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let framing = owner
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    if framing.is_ended() || framing.pending_transmit_len() != 0 {
        owner.control_discovery = Some(discovery);
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let stride = discovery.config.control.maximum_schema_bytes;
    let profile = PeerProfile {
        name: &discovery.name[..discovery.name_length],
        operate: &discovery.bytes[..discovery.lengths[0]],
        select: &discovery.bytes[stride..stride + discovery.lengths[1]],
        cancel: &discovery.bytes[stride * 2..stride * 2 + discovery.lengths[2]],
        token,
        model: discovery.model.unwrap_or(0),
    };
    let status = unsafe {
        prepare(
            arena,
            length,
            owner,
            discovery.config.control,
            deadline_ms,
            profile,
            command,
        )
    };
    if status != 0 {
        owner.control_discovery = Some(discovery);
        return status;
    }
    let (Some(control), Some(numbers)) = (&mut owner.control, &owner.control_numbers) else {
        owner.terminal = FAILED;
        return FAILED;
    };
    control.engineering = discovery.engineering.take();
    let current = super::engineering::check(control);
    unsafe {
        out.write(progress(control, numbers));
    }
    if current { 0 } else { FAILED }
}
/// Check source continuity and copy complete-only capture accounting, without I/O/time tick.
/// # Safety
/// Exclusive discovery; aligned output disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(discovery) = &mut owner.control_discovery else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let current = discovery.check(owner.last_now);
    unsafe {
        out.write(discovery.progress());
    }
    if current { 0 } else { FAILED }
}
/// End read-only capture; cancel=1 explicitly retires only its owned query. No ctlNum or
/// control mutation has been admitted. No implicit I/O/selection/cancel/remote ownership claim.
/// # Safety
/// Exclusive discovery; cancel 0/1; aligned output disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_discovery_end(
    arena: *mut c_void,
    length: usize,
    cancel: u32,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    if cancel > 1 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(discovery) = &mut owner.control_discovery else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Some(id) = discovery.pending {
        if cancel == 0 {
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
        if owner.runner.pending_operation(id).is_some()
            && owner.runner.cancel::<Infallible>(id).is_err()
        {
            return FAILED;
        }
        discovery.pending = None;
        discovery.phase = 6;
    }
    unsafe {
        out.write(discovery.progress());
    }
    owner.control_discovery = None;
    0
}
