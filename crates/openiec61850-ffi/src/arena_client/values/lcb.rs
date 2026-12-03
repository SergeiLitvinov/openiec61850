//! Exclusive native LG lifecycle through the shared typed Rust engine.
use super::text::Text;
use super::{
    ArenaState, BorrowedMmsResponseValue, Engineering, FAILED, Infallible, MmsResponseLimits,
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG,
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OpenIec61850ArenaIdentifier,
    OpenIec61850ArenaSettingEngineering, OpenIec61850ArenaValue, c_void, checkpoint, copy_value,
    describe, limits, mem, output, ranges_overlap, slice, state, valid_byte_range,
};
use openiec61850_mms::{
    caller_ied::{
        lcb::{
            CallerLcbAttribute, CallerLcbCommand, CallerLcbConfig, CallerLcbEdition,
            CallerLcbError, CallerLcbField, CallerLcbLifecycle, CallerLcbObservations,
            CallerLcbPhase, CallerLcbProfile, CallerLcbReference, LCB_FIELDS, with_lcb_request,
        },
        rcb::TriggerOptions,
    },
    runner::MmsPhase,
    variable_access::{
        VariableAccessLimits, decode_read_response_borrowed_with_limits,
        decode_write_response_borrowed_with_limits,
    },
};

/// Explicit profile; no edition, optional error code or time width is discovered or guessed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbProfile {
    /// 1 Edition 1, 20 Edition 2, 21 Edition 2.1; provisional LG mapping.
    pub edition: u32,
    /// Request all four optional journal metadata attributes, 0/1.
    pub metadata: u32,
    /// Positive opaque EntryID byte bound, at most the arena PDU bound.
    pub maximum_entry_id: usize,
    /// Exact binary time width, 4 or 6.
    pub time_octets: u32,
    /// Select an exact unsupported optional-field error code, 0/1.
    pub has_unsupported: u32,
    /// Exact code when selected; zero otherwise. Other errors remain access refusals.
    pub unsupported_error: i64,
}
/// Immutable intended LG address/configuration; strings are copied during begin.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbConfig {
    /// Explicit MMS domain, checked identifier up to 64 bytes.
    pub domain: OpenIec61850ArenaIdentifier,
    /// Explicit logical node, checked identifier with complete mapped-item headroom.
    pub logical_node: OpenIec61850ArenaIdentifier,
    /// Explicit LCB instance, checked identifier with complete mapped-item headroom.
    pub instance: OpenIec61850ArenaIdentifier,
    /// Intended DatSet, up to 129 printable ASCII bytes; empty explicitly detaches.
    pub data_set: OpenIec61850ArenaIdentifier,
    /// Intended LogRef, up to 129 printable ASCII bytes; empty explicitly detaches.
    pub log_reference: OpenIec61850ArenaIdentifier,
    /// Checked six-bit TrgOps wire byte, including zero padding/reserved bits.
    pub trigger_fields: u8,
    /// IntgPd milliseconds, including disabled zero.
    pub integrity_period: u32,
    /// Explicit immutable profile.
    pub profile: OpenIec61850ArenaLcbProfile,
}
/// Actual local admission/transmission/ACK accounting; never a journal continuity receipt.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaLcbProgress {
    /// 1 Inspect, 2 Ready, 3 Configure, 4 Enable, 5 Disable, 6 VerifyConfiguration,
    /// 7 VerifyEnable, 8 VerifyDisable, 9 Failed, 10 Complete.
    pub phase: u32,
    /// Exact original request pending, 0/1.
    pub has_pending: u32,
    /// Original ID when pending, otherwise zero.
    pub invoke_id: u32,
    /// Immutable deadline for the whole workflow.
    pub deadline_ms: u64,
    /// Latest admitted writes: bits 1 DatSet, 2 LogRef, 4 TrgOps, 8 IntgPd, 16 Enable, 32 Disable.
    pub admitted: u32,
    /// Positive lower byte-driver progress while those writes were pending; not peer receipt.
    pub wire_started: u32,
    /// Exact per-member outcomes, including definitive access errors.
    pub acknowledged: u32,
    /// Exact positive per-member outcomes, separate from readback/delivery.
    pub succeeded: u32,
    /// Admitted latest attempts without exact outcomes; survives cancellation/failure.
    pub uncertain: u32,
    /// Any Write admitted in this session, 0/1.
    pub mutation_possible: u32,
    /// Complete current observation provides enabled, 0/1.
    pub has_enabled: u32,
    /// Observed LogEna when has_enabled=1, 0/1.
    pub enabled: u32,
    /// Most recent complete core observation matches immutable intent, 0/1.
    pub configuration_verified: u32,
    /// Optional access mask: OldEntr, NewEntr, OldEntrTm, NewEntrTm.
    pub metadata_access: u32,
    /// Optional caller-selected unsupported error mask, same order.
    pub metadata_unsupported: u32,
    /// Exact optional access/unsupported codes, zero for other fields.
    pub metadata_errors: [i64; 4],
    /// 0 none, 1 profile, 2 reference, 3 type, 4 value, 5 readonly, 6 state,
    /// 7 deadline, 8 source, 9 transport, 10 cancellation, 11 response,
    /// 12 access, 13 enabled, 14 mismatch, 15 negative, 16 clock regression.
    pub failure: u32,
    /// Attribute 1..9 only for access failure, otherwise zero.
    pub failed_attribute: u32,
    /// Exact DataAccessError only for access failure, otherwise zero.
    pub access_error: i64,
    /// Always zero: continuity unknown. ACK, IDs and timestamps never prove delivery/history.
    pub continuity: u32,
}
/// One checked field copied before explicit DATA acceptance; no pointer borrows the arena.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaLcbObservation {
    /// Correlated original Read ID.
    pub invoke_id: u32,
    /// 1 LogEna, 2 DatSet, 3 LogRef, 4 TrgOps, 5 IntgPd, 6 OldEntr,
    /// 7 NewEntr, 8 OldEntrTm, 9 NewEntrTm.
    pub attribute: u32,
    /// 0 value, 1 access refusal, 2 explicitly selected unsupported, 3 not requested.
    pub status: u32,
    /// Exact signed code for access/unsupported, zero otherwise.
    pub access_error: i64,
    /// Checked scalar or caller-owned copied bytes for status=0; zero otherwise.
    pub value: OpenIec61850ArenaValue,
}
pub(in crate::arena_client) struct LcbSession {
    lifecycle: CallerLcbLifecycle,
    profile: CallerLcbProfile,
    engineering: Engineering,
    domain: Text,
    node: Text,
    instance: Text,
    data_set: Text,
    log_reference: Text,
    triggers: TriggerOptions,
    period: u32,
}
impl LcbSession {
    fn reference(&self) -> CallerLcbReference<'_> {
        CallerLcbReference::new(self.domain.text(), self.node.text(), self.instance.text())
            .expect("checked immutable LCB address")
    }
    fn config(&self) -> CallerLcbConfig<'_> {
        CallerLcbConfig {
            data_set: self.data_set.text(),
            log_reference: self.log_reference.text(),
            triggers: self.triggers,
            period: self.period,
        }
    }
    fn progress(&self) -> OpenIec61850ArenaLcbProgress {
        use CallerLcbError as E;
        use CallerLcbPhase as P;
        let p = self.lifecycle.progress();
        let (failure, failed_attribute, access_error) = match p.failure {
            None => (0, 0, 0),
            Some(E::Access { attribute, code }) => (12, attribute_number(attribute), code),
            Some(e) => (
                match e {
                    E::Profile => 1,
                    E::Reference => 2,
                    E::Type => 3,
                    E::Value => 4,
                    E::ReadOnly => 5,
                    E::State => 6,
                    E::Deadline => 7,
                    E::Source => 8,
                    E::Transport => 9,
                    E::Cancelled => 10,
                    E::Response => 11,
                    E::Enabled => 13,
                    E::Mismatch => 14,
                    E::Negative => 15,
                    E::Clock => 16,
                    E::Access { .. } => unreachable!(),
                },
                0,
                0,
            ),
        };
        OpenIec61850ArenaLcbProgress {
            phase: match p.phase {
                P::Inspect => 1,
                P::Ready => 2,
                P::Configure => 3,
                P::Enable => 4,
                P::Disable => 5,
                P::VerifyConfiguration => 6,
                P::VerifyEnable => 7,
                P::VerifyDisable => 8,
                P::Failed => 9,
                P::Complete => 10,
            },
            has_pending: u32::from(p.pending.is_some()),
            invoke_id: p.pending.unwrap_or(0),
            deadline_ms: p.deadline_ms,
            admitted: u32::from(p.admitted),
            wire_started: u32::from(p.wire_started),
            acknowledged: u32::from(p.acknowledged),
            succeeded: u32::from(p.succeeded),
            uncertain: u32::from(p.uncertain),
            mutation_possible: u32::from(p.mutation_possible),
            has_enabled: u32::from(p.enabled.is_some()),
            enabled: u32::from(p.enabled.unwrap_or(false)),
            configuration_verified: u32::from(p.configuration_verified),
            metadata_access: u32::from(p.metadata_access),
            metadata_unsupported: u32::from(p.metadata_unsupported),
            metadata_errors: p.metadata_errors,
            failure,
            failed_attribute,
            access_error,
            continuity: 0,
        }
    }
    pub(in crate::arena_client) fn negative(&mut self, id: u32) -> bool {
        self.lifecycle.retire(id, CallerLcbError::Negative).is_ok()
    }
}
fn attribute_number(a: CallerLcbAttribute) -> u32 {
    u32::try_from(
        LCB_FIELDS
            .iter()
            .position(|&v| v == a)
            .expect("complete LCB field set")
            + 1,
    )
    .expect("nine fields")
}
pub(in crate::arena_client) fn lcb_fail(s: &mut ArenaState, error: CallerLcbError) {
    if let Some(lcb) = &mut s.lcb {
        lcb.lifecycle.fail(error);
    }
}
pub(in crate::arena_client) fn lcb_transmitted(s: &mut ArenaState) {
    if let Some(lcb) = &mut s.lcb {
        lcb.lifecycle.note_transmit();
    }
}
pub(in crate::arena_client) fn lcb_current(s: &mut ArenaState, now: u64) -> bool {
    let Some(lcb) = &mut s.lcb else {
        return true;
    };
    if lcb.lifecycle.progress().failure.is_some() {
        return false;
    }
    if !lcb.engineering.current() {
        lcb.lifecycle.fail(CallerLcbError::Source);
        return false;
    }
    if s.runner.phase() != MmsPhase::Associated {
        lcb.lifecycle.fail(CallerLcbError::Transport);
        return false;
    }
    lcb.lifecycle.check(now).is_ok()
}
fn tick(s: &mut ArenaState, now: u64) -> bool {
    checkpoint(s, now, 0) == 0 && s.lcb.is_some() && lcb_current(s, now)
}
fn bounds(s: &ArenaState) -> VariableAccessLimits {
    VariableAccessLimits {
        max_items: 9,
        ..limits(s)
    }
}
fn publish(s: &ArenaState, out: *mut OpenIec61850ArenaLcbProgress) {
    if let Some(lcb) = &s.lcb {
        unsafe {
            out.write(lcb.progress());
        }
    }
}

/// Begin an exclusive original-association LCB workflow with required continuous source evidence.
/// No request is queued; all core fields must first be inspected. QueryLog remains separate.
/// # Safety
/// Exclusive stable initialized arena. Output is writable/aligned and disjoint from the arena
/// and retained callback context. All text spans are readable and outside the arena. Callback
/// and context stay valid until end/deinit and cannot reenter, unwind, mutate the arena or alias
/// any operation output. Evidence must continuously bind the exact peer/address/association and
/// intended DataSet/journal; sampled counters alone are insufficient.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Complete immutable input/source admission before installing the exclusive session"
)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaLcbConfig,
    source: OpenIec61850ArenaSettingEngineering,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    if !output(arena, length, out)
        || ranges_overlap(
            source.context.cast(),
            1,
            out.cast(),
            mem::size_of::<OpenIec61850ArenaLcbProgress>(),
        )
    {
        return ARG;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.rcb.is_some()
        || s.lcb.is_some()
        || s.awaiting_data
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return STATE;
    }
    let framing = s
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    if framing.is_ended() || framing.pending_transmit_len() != 0 {
        return STATE;
    }
    let p = config.profile;
    if deadline_ms > s.deadline
        || now_ms >= deadline_ms
        || p.metadata > 1
        || p.has_unsupported > 1
        || (p.has_unsupported == 0 && p.unsupported_error != 0)
        || p.maximum_entry_id > s.maximum_pdu
    {
        return ARG;
    }
    let edition = match p.edition {
        1 => CallerLcbEdition::One,
        20 => CallerLcbEdition::Two,
        21 => CallerLcbEdition::TwoOne,
        _ => return ARG,
    };
    let profile = CallerLcbProfile {
        edition,
        metadata: p.metadata != 0,
        maximum_entry_id: p.maximum_entry_id,
        time_octets: p.time_octets as usize,
        optional_unsupported: (p.has_unsupported != 0).then_some(p.unsupported_error),
    };
    let copied = (|| unsafe {
        Some((
            Text::new(arena, length, config.domain, 64)?,
            Text::new(arena, length, config.logical_node, 64)?,
            Text::new(arena, length, config.instance, 64)?,
            Text::allow_empty(arena, length, config.data_set, 129)?,
            Text::allow_empty(arena, length, config.log_reference, 129)?,
        ))
    })();
    let Some((domain, node, instance, data_set, log_reference)) = copied else {
        return ARG;
    };
    let Ok(triggers) = TriggerOptions::from_wire(config.trigger_fields) else {
        return ARG;
    };
    let lifecycle = CallerLcbLifecycle::new(deadline_ms);
    let Ok(reference) = CallerLcbReference::new(domain.text(), node.text(), instance.text()) else {
        return ARG;
    };
    let intended = CallerLcbConfig {
        data_set: data_set.text(),
        log_reference: log_reference.text(),
        triggers,
        period: config.integrity_period,
    };
    if with_lcb_request(reference, profile, intended, &lifecycle, bounds(s), |_| {
        Ok(())
    })
    .is_err()
    {
        return ARG;
    }
    let Ok(engineering) = Engineering::new(source, arena, length) else {
        return FAILED;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    s.lcb = Some(LcbSession {
        lifecycle,
        profile,
        engineering,
        domain,
        node,
        instance,
        data_set,
        log_reference,
        triggers,
        period: config.integrity_period,
    });
    publish(s, out);
    0
}
/// Queue one canonical Read/Write with the original ID and unchanged session deadline; no I/O.
/// # Safety
/// Exclusive initialized arena and valid writable aligned output outside arena/callback context.
#[unsafe(no_mangle)]
#[allow(
    clippy::missing_panics_doc,
    reason = "Private invariant after exclusive complete session admission"
)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    invoke_id: u32,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return ARG;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if !tick(s, now_ms) {
        publish(s, out);
        return FAILED;
    }
    let limits = bounds(s);
    let lcb = s.lcb.as_mut().expect("checked LCB session");
    if lcb.lifecycle.preflight(now_ms).is_err() {
        publish(s, out);
        return STATE;
    }
    let queued = with_lcb_request(
        lcb.reference(),
        lcb.profile,
        lcb.config(),
        &lcb.lifecycle,
        limits,
        |request| {
            Ok(s.runner.queue::<Infallible>(
                invoke_id,
                lcb.lifecycle.progress().deadline_ms,
                request,
                limits,
            ))
        },
    );
    if !matches!(queued, Ok(Ok(()))) {
        publish(s, out);
        return STATE;
    }
    lcb.lifecycle
        .admit(invoke_id, now_ms)
        .expect("unchanged preflighted original queue");
    publish(s, out);
    0
}
/// Copy a requested checked field from retained DATA without retiring it. The whole Read,
/// including late optional types and correlation, is validated first. Short output publishes
/// required value.length only, leaving DATA, original ID and byte output unchanged.
/// # Safety
/// Exclusive initialized arena. Output and capacity bytes are writable, mutually disjoint and
/// outside the entire arena and retained callback context. NULL bytes require zero capacity.
#[unsafe(no_mangle)]
#[allow(
    clippy::missing_panics_doc,
    reason = "Private invariant after exclusive complete session admission"
)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_read_value(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    attribute: u32,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaLcbObservation,
) -> i32 {
    if !(1..=9).contains(&attribute)
        || !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            bytes,
            capacity,
            out.cast(),
            mem::size_of::<OpenIec61850ArenaLcbObservation>(),
        )
    {
        return ARG;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if !tick(s, now_ms) || !s.awaiting_data {
        return FAILED;
    }
    let limits = bounds(s);
    let lcb = s.lcb.as_ref().expect("checked LCB session");
    if !lcb.lifecycle.reading() {
        return STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return STATE;
    };
    let Ok((id, values)) = decode_read_response_borrowed_with_limits(payload, limits) else {
        return FAILED;
    };
    if lcb
        .lifecycle
        .preflight_ack(
            id,
            BorrowedMmsResponseValue::Read(values),
            lcb.config(),
            lcb.profile,
        )
        .is_err()
    {
        return FAILED;
    }
    let Ok(observed) = CallerLcbObservations::new(values, lcb.profile) else {
        return FAILED;
    };
    let mut result = OpenIec61850ArenaLcbObservation {
        invoke_id: id,
        attribute,
        ..Default::default()
    };
    match observed.field(LCB_FIELDS[attribute as usize - 1]) {
        CallerLcbField::NotRequested => result.status = 3,
        CallerLcbField::Access(code) => {
            result.status = 1;
            result.access_error = code;
        }
        CallerLcbField::Unsupported(code) => {
            result.status = 2;
            result.access_error = code;
        }
        CallerLcbField::Value(value) => {
            let Some(metadata) = describe(value.data(), limits.data) else {
                return FAILED;
            };
            result.value = metadata;
            if capacity < metadata.length {
                unsafe {
                    out.write(result);
                }
                return SMALL;
            }
            let destination = if metadata.length == 0 {
                &mut []
            } else {
                unsafe { slice::from_raw_parts_mut(bytes, metadata.length) }
            };
            if copy_value(value.data(), limits.data, destination).is_err() {
                return FAILED;
            }
            if metadata.length != 0 {
                result.value.bytes = bytes;
            }
        }
    }
    unsafe {
        out.write(result);
    }
    0
}
/// Accept the exact fully preflighted Read/Write. Partial ACK/core access/readback mismatch
/// retires that ID, publishes exact progress and returns failure. Malformed packets retire
/// nothing. Confirmed MMS Error/Reject uses the existing take_negative function.
/// # Safety
/// Exclusive initialized arena and writable aligned output outside arena/callback context.
#[unsafe(no_mangle)]
#[allow(
    clippy::missing_panics_doc,
    reason = "Private invariant after exclusive complete session admission"
)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return ARG;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if !tick(s, now_ms) || !s.awaiting_data {
        publish(s, out);
        return FAILED;
    }
    let limits = bounds(s);
    let lcb = s.lcb.as_ref().expect("checked LCB session");
    let Some(payload) = s.runner.runner().received_payload() else {
        return STATE;
    };
    let decoded = if lcb.lifecycle.reading() {
        decode_read_response_borrowed_with_limits(payload, limits)
            .map(|(id, v)| (id, BorrowedMmsResponseValue::Read(v)))
    } else {
        decode_write_response_borrowed_with_limits(payload, limits)
            .map(|(id, v)| (id, BorrowedMmsResponseValue::Write(v)))
    };
    let Ok((id, value)) = decoded else {
        return FAILED;
    };
    let Ok(ack) = lcb
        .lifecycle
        .preflight_ack(id, value, lcb.config(), lcb.profile)
    else {
        return FAILED;
    };
    if s.runner
        .accept_response::<Infallible>(
            now_ms,
            MmsResponseLimits {
                variables: limits,
                ..Default::default()
            },
        )
        .is_err()
    {
        return FAILED;
    }
    s.awaiting_data = false;
    let accepted = s
        .lcb
        .as_mut()
        .expect("retained LCB session")
        .lifecycle
        .acknowledge(ack);
    publish(s, out);
    if accepted.is_ok() { 0 } else { FAILED }
}
/// Explicit command: 1 inspect, 2 configure, 3 enable, 4 disable, 5 finish. No I/O or retry.
/// Configure requires disabled observation; enable requires matching nonempty configuration.
/// # Safety
/// Exclusive initialized arena and writable aligned output outside arena/callback context.
#[unsafe(no_mangle)]
#[allow(
    clippy::missing_panics_doc,
    reason = "Private invariant after exclusive complete session admission"
)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_command(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    command: u32,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return ARG;
    }
    let command = match command {
        1 => CallerLcbCommand::Inspect,
        2 => CallerLcbCommand::Configure,
        3 => CallerLcbCommand::Enable,
        4 => CallerLcbCommand::Disable,
        5 => CallerLcbCommand::Finish,
        _ => return ARG,
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if !tick(s, now_ms) {
        publish(s, out);
        return FAILED;
    }
    let lcb = s.lcb.as_mut().expect("checked LCB session");
    let intended = CallerLcbConfig {
        data_set: lcb.data_set.text(),
        log_reference: lcb.log_reference.text(),
        triggers: lcb.triggers,
        period: lcb.period,
    };
    let accepted = lcb.lifecycle.command(command, intended, now_ms);
    publish(s, out);
    if accepted.is_ok() { 0 } else { STATE }
}
/// Copy original progress even after stop/source loss; performs no transport I/O.
/// # Safety
/// Exclusive initialized arena and writable aligned output outside arena/callback context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return ARG;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if s.lcb.is_none() {
        return STATE;
    }
    lcb_current(s, s.last_now);
    publish(s, out);
    0
}
/// End a completed workflow, or explicitly abandon with abandon=1. Abandon retires only the
/// exact local ID, retains uncertainty and permanently stops this arena before releasing its
/// source lease. Caller must close the external transport; queued bytes are never replayed,
/// cancelled remotely, disabled or rolled back here. No I/O or callback survives success.
/// # Safety
/// Exclusive initialized arena and writable aligned output outside arena/callback context.
#[unsafe(no_mangle)]
#[allow(
    clippy::missing_panics_doc,
    reason = "Private invariant after exclusive complete session admission"
)]
pub unsafe extern "C" fn openiec61850_arena_client_lcb_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    if abandon > 1 || !output(arena, length, out) {
        return ARG;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    let Some(lcb) = &mut s.lcb else {
        return STATE;
    };
    let unfinished = lcb.lifecycle.progress().phase != CallerLcbPhase::Complete;
    if unfinished && abandon == 0 {
        publish(s, out);
        return STATE;
    }
    if unfinished {
        lcb.lifecycle.fail(CallerLcbError::Cancelled);
        if let Some(id) = lcb.lifecycle.progress().pending {
            if s.runner.pending_operation(id).is_some()
                && s.runner.cancel::<Infallible>(id).is_err()
            {
                publish(s, out);
                return FAILED;
            }
            lcb.lifecycle
                .retire(id, CallerLcbError::Cancelled)
                .expect("exact locally retired LCB ID");
        }
        s.terminal = FAILED;
    }
    publish(s, out);
    s.lcb = None;
    0
}
