//! Original-association C subscription through shared Rust RCB plans and acknowledged lifecycle.
mod metadata;
mod pool;
pub use pool::*;
mod scalar;
use super::{
    ArenaState, BorrowedDataValues, BorrowedMmsRequest, BorrowedMmsResponseValue,
    BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables,
    BorrowedWriteRequest, FAILED, Infallible, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaIdentifier, c_void, checkpoint, decode_read_response_borrowed_with_limits,
    decode_write_response_borrowed_with_limits, limits, output, state,
};
use crate::arena_client::MmsPhase;
pub use metadata::*;
use openiec61850_mms::caller_ied::{
    rcb::{
        CallerBrcbConfig, CallerBrcbStart, CallerRcbError, CallerRcbLifecycle,
        CallerRcbLifecycleError, CallerRcbPhase, CallerRcbPolicy, CallerRcbReference,
        CallerUrcbConfig, ReportOptions, TriggerOptions, planned_rcb_attribute, planned_rcb_value,
        validate_rcb_ack, validate_rcb_configuration,
    },
    report::ReportClass,
};
pub use scalar::*;
/// Immutable subscription input, copied during begin; all names/text use shared Rust bounds.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaRcbConfig {
    /// 1 URCB, 2 BRCB; no class inference.
    pub class: u32,
    /// Explicit MMS domain identifier, at most 64 bytes.
    pub domain: OpenIec61850ArenaIdentifier,
    /// Logical-node identifier, at most 64 bytes; shared complete-item headroom also applies.
    pub logical_node: OpenIec61850ArenaIdentifier,
    /// RCB instance identifier, at most 64 bytes.
    pub instance: OpenIec61850ArenaIdentifier,
    /// Nonempty visible RptID, at most 129 bytes.
    pub report_id: OpenIec61850ArenaIdentifier,
    /// Nonempty complete wire DatSet, at most 129 bytes.
    pub data_set: OpenIec61850ArenaIdentifier,
    /// Shared checked ten-bit OptFlds wire contents, including padding/reserved bits.
    pub optional_fields: [u8; 2],
    /// Shared checked six-bit TrgOps wire contents, including padding/reserved bits.
    pub trigger_fields: u8,
    /// BufTm milliseconds.
    pub buffer_time: u32,
    /// IntgPd milliseconds, including disabled zero.
    pub integrity_period: u32,
    /// BRCB optional ResvTms support is explicitly selected, 0/1. URCB must use zero.
    pub has_reservation: u32,
    /// -1 or positive i16 seconds when selected; zero otherwise.
    pub reservation_seconds: i32,
    /// 0 fresh, 1 explicit destructive purge, 2 verified resume. URCB must use zero.
    pub start: u32,
    /// Exact eight-byte resume EntryID; all zero for non-resume startup.
    pub entry_id: [u8; 8],
}
/// Recovery/accounting; no value claims remote rollback, release or report delivery.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaRcbProgress {
    /// 1 ReadEnabled, 2 ReadReserved, 3 Reserve, 4 DatSet, 5 RptID, 6 OptFlds,
    /// 7 TrgOps, 8 BufTm, 9 IntgPd, 10 EntryID, 11 PurgeBuf, 12 Enable,
    /// 13 Active, 14 GI, 15 Disable, 16 Release, 17 Complete, 18 Failed.
    pub phase: u32,
    /// Original configured class, 1/2.
    pub class: u32,
    /// Exact original operation is pending, 0/1.
    pub has_pending: u32,
    /// Original pending ID, otherwise zero.
    pub invoke_id: u32,
    /// Reservation was admitted without acknowledged release, 0/1.
    pub lease_possible: u32,
    /// At least one Write admitted; retained even after successful completion, 0/1.
    pub mutation_possible: u32,
    /// Common configuration steps are resume-verification Reads, 0/1.
    pub verifying: u32,
    /// Current explicit startup/GI/cleanup group deadline; not refreshed by next/accept.
    pub deadline_ms: u64,
    /// 0 none, 1 access failure, 2 already active/reserved, 3 configuration mismatch,
    /// 4 confirmed negative, 5 explicit abandon, 6 deadline, 7 lost engineering evidence.
    pub failure: u32,
    /// Exact signed DataAccessError only for failure=1.
    pub access_error: i64,
}
use super::text::Text;
pub(crate) struct RcbSession {
    engineering: Option<super::Engineering>,
    evidence: super::OpenIec61850ArenaSettingEvidence,
    metadata: Option<metadata::Metadata>,
    pub(crate) lifecycle: CallerRcbLifecycle,
    class: ReportClass,
    domain: Text,
    node: Text,
    instance: Text,
    report: Text,
    data_set: Text,
    options: ReportOptions,
    triggers: TriggerOptions,
    buffer_time: u32,
    integrity_period: u32,
    reservation: Option<i16>,
    start: CallerBrcbStart,
    failure: u32,
    denied: i64,
}
impl RcbSession {
    fn reference(&self) -> Result<CallerRcbReference<'_>, CallerRcbError> {
        CallerRcbReference::new(
            self.domain.text(),
            self.node.text(),
            self.instance.text(),
            self.class,
        )
    }
    fn common(&self) -> CallerUrcbConfig<'_> {
        CallerUrcbConfig {
            report_id: self.report.text(),
            data_set: self.data_set.text(),
            options: self.options,
            triggers: self.triggers,
            buffer_time: self.buffer_time,
            integrity_period: self.integrity_period,
        }
    }
    fn buffered(&self) -> Option<CallerBrcbConfig<'_>> {
        (self.class == ReportClass::Buffered).then(|| CallerBrcbConfig {
            common: self.common(),
            reservation_seconds: self.reservation,
            start: self.start,
        })
    }
    fn progress(&self) -> OpenIec61850ArenaRcbProgress {
        let r = self.lifecycle.recovery();
        let pending = self.lifecycle.pending().or_else(|| {
            self.metadata
                .as_ref()
                .and_then(openiec61850_mms::caller_ied::rcb::CallerRcbMetadataCapture::pending)
        });
        OpenIec61850ArenaRcbProgress {
            phase: match r.phase {
                CallerRcbPhase::ReadEnabled => 1,
                CallerRcbPhase::ReadReserved => 2,
                CallerRcbPhase::Reserve => 3,
                CallerRcbPhase::DataSet => 4,
                CallerRcbPhase::ReportId => 5,
                CallerRcbPhase::Options => 6,
                CallerRcbPhase::Triggers => 7,
                CallerRcbPhase::BufferTime => 8,
                CallerRcbPhase::IntegrityPeriod => 9,
                CallerRcbPhase::EntryId => 10,
                CallerRcbPhase::PurgeBuffer => 11,
                CallerRcbPhase::Enable => 12,
                CallerRcbPhase::Active => 13,
                CallerRcbPhase::GeneralInterrogation => 14,
                CallerRcbPhase::Disable => 15,
                CallerRcbPhase::Release => 16,
                CallerRcbPhase::Complete => 17,
                CallerRcbPhase::Failed => 18,
            },
            class: if self.class == ReportClass::Buffered {
                2
            } else {
                1
            },
            has_pending: u32::from(pending.is_some()),
            invoke_id: pending.unwrap_or(0),
            lease_possible: u32::from(r.lease_possible),
            mutation_possible: u32::from(r.mutation_possible),
            verifying: u32::from(self.lifecycle.verifying_configuration()),
            deadline_ms: self.lifecycle.deadline_ms(),
            failure: self.failure,
            access_error: if self.failure == 1 { self.denied } else { 0 },
        }
    }
    pub(in crate::arena_client) fn negative(&mut self, id: u32) -> bool {
        if let Some(m) = &mut self.metadata
            && m.pending() == Some(id)
        {
            if m.retire(id).is_err() {
                return false;
            }
            self.failure = 4;
            self.lifecycle.fail();
            return true;
        }
        if self.lifecycle.pending() != Some(id) {
            return true;
        }
        self.failure = 4;
        self.lifecycle.retire::<Infallible>(id).is_ok()
    }
}
pub(in crate::arena_client) fn rcb_current(owner: &mut ArenaState, now: u64) -> bool {
    owner
        .rcb
        .as_mut()
        .is_none_or(|rcb| session_current(rcb, now))
}
fn session_current(rcb: &mut RcbSession, now: u64) -> bool {
    if rcb.lifecycle.phase() != CallerRcbPhase::Failed
        && rcb.engineering.as_ref().is_some_and(|e| !e.current())
    {
        rcb.failure = 7;
        rcb.lifecycle.fail();
        if let Some(m) = &mut rcb.metadata {
            m.fail();
        }
    }
    if let Some(m) = &mut rcb.metadata
        && m.phase() != openiec61850_mms::caller_ied::rcb::CallerRcbMetadataPhase::Failed
        && m.check_deadline(now).is_err()
        && rcb.lifecycle.phase() != CallerRcbPhase::Failed
    {
        m.fail();
        rcb.failure = 6;
        rcb.lifecycle.fail();
    }
    if !matches!(
        rcb.lifecycle.phase(),
        CallerRcbPhase::Active | CallerRcbPhase::Complete | CallerRcbPhase::Failed
    ) && now >= rcb.lifecycle.deadline_ms()
    {
        rcb.failure = 6;
        rcb.lifecycle.fail();
    }
    if rcb.lifecycle.phase() == CallerRcbPhase::Failed
        && let Some(m) = &mut rcb.metadata
    {
        m.fail();
    }
    rcb.lifecycle.phase() != CallerRcbPhase::Failed
}
fn tick(owner: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(owner, now, 0) != 0 {
        return owner.terminal;
    }
    if owner.rcb.is_none() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if rcb_current(owner, now) { 0 } else { FAILED }
}
/// Copy and validate one fixed-size acknowledged subscription on an idle original association.
/// No allocation, I/O, request ID or mutation is admitted. Shared reference/text/bit and mapped
/// suffix preflight runs before installation. Config pointers are borrowed only during this call.
/// # Safety
/// Exclusive initialized stable/private region obtained from current client_layout; readable
/// config extents and aligned writable progress are disjoint from the entire region and one another.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Complete fixed-bank configuration and original-owner preflight precedes installation"
)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaRcbConfig,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !rcb_idle(s) || s.rcb_serial == u64::MAX {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if deadline_ms > s.deadline
        || now_ms >= deadline_ms
        || config.has_reservation > 1
        || config.start > 2
        || (config.has_reservation == 0 && config.reservation_seconds != 0)
        || (config.start != 2 && config.entry_id != [0; 8])
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let class = match config.class {
        1 if config.has_reservation == 0 && config.start == 0 => ReportClass::Unbuffered,
        2 => ReportClass::Buffered,
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    let Some(domain) = (unsafe { Text::new(arena, length, config.domain, 64) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(node) = (unsafe { Text::new(arena, length, config.logical_node, 64) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(instance) = (unsafe { Text::new(arena, length, config.instance, 64) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(report) = (unsafe { Text::new(arena, length, config.report_id, 129) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(data_set) = (unsafe { Text::new(arena, length, config.data_set, 129) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(options) = ReportOptions::from_wire(config.optional_fields) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(triggers) = TriggerOptions::from_wire(config.trigger_fields) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let reservation = if config.has_reservation == 1 {
        let Ok(seconds) = i16::try_from(config.reservation_seconds) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        Some(seconds)
    } else {
        None
    };
    let start = match config.start {
        0 => CallerBrcbStart::Fresh { purge: false },
        1 => CallerBrcbStart::Fresh { purge: true },
        _ => CallerBrcbStart::Resume(config.entry_id),
    };
    let policy = if class == ReportClass::Unbuffered {
        CallerRcbPolicy::Unbuffered
    } else {
        CallerRcbPolicy::Buffered {
            reservation: reservation.is_some(),
            start,
        }
    };
    let rcb = RcbSession {
        engineering: None,
        evidence: super::OpenIec61850ArenaSettingEvidence::default(),
        metadata: None,
        lifecycle: CallerRcbLifecycle::new(policy, deadline_ms),
        class,
        domain,
        node,
        instance,
        report,
        data_set,
        options,
        triggers,
        buffer_time: config.buffer_time,
        integrity_period: config.integrity_period,
        reservation,
        start,
        failure: 0,
        denied: 0,
    };
    let Ok(reference) = rcb.reference() else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if validate_rcb_configuration(
        reference,
        rcb.common(),
        rcb.buffered(),
        limits(s).max_identifier_length,
        s.item.len(),
    )
    .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !pool::unique(s, &rcb) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        out.write(rcb.progress());
    }
    s.rcb = Some(rcb);
    s.rcb_serial += 1;
    s.rcb_generation = s.rcb_serial;
    0
}
/// Queue one shared canonical step using an explicit original ID and unchanged group deadline.
/// Queue refusal preserves phase, ID and uncertainty. No implicit GI/retry/reconnect or I/O.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        if let Some(rcb) = &s.rcb {
            unsafe {
                out.write(rcb.progress());
            }
        }
        return status;
    }
    let bounds = limits(s);
    let Some(rcb) = &mut s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if rcb.lifecycle.preflight::<Infallible>(now_ms) != Ok(true) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(reference) = rcb.reference() else {
        return FAILED;
    };
    let Ok(attribute) = planned_rcb_attribute(&rcb.lifecycle) else {
        return FAILED;
    };
    let Ok(name) = reference.attribute_into(attribute, bounds.max_identifier_length, s.item) else {
        return FAILED;
    };
    let variable = [BorrowedVariableSpecification {
        name,
        alternate_access: None,
    }];
    let variables =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variable));
    let mut scratch = [0; 3];
    let buffered = rcb.buffered();
    let values;
    let request = if rcb.lifecycle.reading() {
        let read = BorrowedReadRequest {
            specification_with_result: false,
            variables,
        };
        // Synchronous encoding validates the complete mapped service before queue admission.
        BorrowedMmsRequest::Read(read)
    } else {
        let Ok(value) = planned_rcb_value(
            &rcb.lifecycle,
            rcb.common(),
            buffered.as_ref(),
            &mut scratch,
        ) else {
            return FAILED;
        };
        values = [value.data()];
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&values),
        })
    };
    if s.runner
        .queue::<Infallible>(id, rcb.lifecycle.deadline_ms(), request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if rcb.lifecycle.admit::<Infallible>(id, now_ms).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    unsafe {
        out.write(rcb.progress());
    }
    0
}
/// Preflight exact ID/service, full scalar shape and shared semantic configuration, then retire
/// the original typed request. Malformed/uncorrelated/extra-result refusal preserves DATA/ID for
/// retry. Definitive denial/active/mismatch retires the exact ID and stops with recovery copied.
/// Negative PDUs use take_negative. Unsolicited reports use the existing report routing/getters.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        if let Some(rcb) = &s.rcb {
            unsafe {
                out.write(rcb.progress());
            }
        }
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = limits(s);
    let Some(rcb) = &mut s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(expected) = rcb.lifecycle.pending() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (id, value, operation) = if rcb.lifecycle.reading() {
        let Ok((id, values)) = decode_read_response_borrowed_with_limits(payload, bounds) else {
            return FAILED;
        };
        if values.len() != 1 {
            return FAILED;
        }
        (
            id,
            BorrowedMmsResponseValue::Read(values),
            MmsOperation::Read {
                expected_count: Some(1),
            },
        )
    } else {
        let Ok((id, values)) = decode_write_response_borrowed_with_limits(payload, bounds) else {
            return FAILED;
        };
        if values.len() != 1 {
            return FAILED;
        }
        (
            id,
            BorrowedMmsResponseValue::Write(values),
            MmsOperation::Write { expected_count: 1 },
        )
    };
    if id != expected || s.runner.pending_operation(id) != Some(operation) {
        return FAILED;
    }
    let result = validate_rcb_ack::<Infallible>(&rcb.lifecycle, rcb.common(), value);
    let (failure, denied) = match result {
        Ok(()) => (0, 0),
        Err(CallerRcbLifecycleError::Denied(code)) => (1, code),
        Err(CallerRcbLifecycleError::AlreadyActive) => (2, 0),
        Err(CallerRcbLifecycleError::ConfigurationMismatch) => (3, 0),
        _ => return FAILED,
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
    let committed = if failure == 0 {
        rcb.lifecycle.acknowledge::<Infallible>(id).is_ok()
    } else {
        rcb.failure = failure;
        rcb.denied = denied;
        rcb.lifecycle.retire::<Infallible>(id).is_ok()
    };
    if !committed {
        s.terminal = FAILED;
        return FAILED;
    }
    unsafe {
        out.write(rcb.progress());
    }
    if failure == 0 { 0 } else { FAILED }
}
/// Explicitly start command 1 GI or 2 acknowledged disable/release with a new group deadline.
/// Only Active is admitted. GI acknowledgement is not report delivery. No request or I/O here.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_command(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    command: u32,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    if !output(arena, length, out) || !(1..=2).contains(&command) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if deadline_ms > s.deadline || now_ms >= deadline_ms {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let Some(rcb) = &mut s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if rcb
        .metadata
        .as_ref()
        .is_some_and(|m| m.metadata().is_none())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let result = if command == 1 {
        rcb.lifecycle.begin_gi(deadline_ms)
    } else {
        rcb.lifecycle.begin_unsubscribe(deadline_ms)
    };
    if result.is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if command == 2
        && let Some(m) = &mut rcb.metadata
    {
        m.fail();
    }
    unsafe {
        out.write(rcb.progress());
    }
    0
}
/// Inspect recovery without changing original ownership; phase deadline expiry is latched.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    rcb_current(s, s.last_now);
    let Some(rcb) = &s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(rcb.progress());
    }
    0
}
/// Release a Complete session, or explicitly abandon unfinished/failed work with abandon=1.
/// Abandon locally retires only the original pending ID and retains copied mutation/reservation
/// uncertainty. No wire Cancel/disable/release/reconnect/retry or implicit remote cleanup occurs.
/// Held DATA remains for explicit discard. External reconciliation/transport closure is caller-owned.
/// # Safety
/// Exclusive live client/session; aligned writable recovery disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    if abandon > 1 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(rcb) = &mut s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if rcb.lifecycle.phase() != CallerRcbPhase::Complete && abandon == 0 {
        unsafe {
            out.write(rcb.progress());
        }
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if rcb.lifecycle.phase() != CallerRcbPhase::Complete {
        if rcb.failure == 0 {
            rcb.failure = 5;
        }
        rcb.lifecycle.fail();
        if let Some(m) = &mut rcb.metadata {
            if let Some(id) = m.pending() {
                if s.runner.pending_operation(id).is_some()
                    && s.runner.cancel::<Infallible>(id).is_err()
                {
                    return FAILED;
                }
                if m.retire(id).is_err() {
                    return FAILED;
                }
            }
            m.fail();
        }
        if let Some(id) = rcb.lifecycle.pending() {
            if s.runner.pending_operation(id).is_some()
                && s.runner.cancel::<Infallible>(id).is_err()
            {
                return FAILED;
            }
            if rcb.lifecycle.retire::<Infallible>(id).is_err() {
                return FAILED;
            }
        }
    }
    unsafe {
        out.write(rcb.progress());
    }
    s.rcb = None;
    s.rcb_generation = 0;
    0
}

fn rcb_idle(s: &mut ArenaState) -> bool {
    if (s.rcb.is_some() || s.lcb.is_some())
        || s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || s.awaiting_data
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return false;
    }
    let framing = s
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    !framing.is_ended() && framing.pending_transmit_len() == 0
}
