//! Exact original-owner readback and retained report identity under a continuous engineering lease.
use super::super::{Engineering, OpenIec61850ArenaSettingEngineering, output};
use super::{
    ArenaState, BorrowedMmsRequest, BorrowedReadRequest, BorrowedVariableAccess,
    BorrowedVariableSpecification, BorrowedVariables, CallerRcbPhase, FAILED, Infallible, MmsPhase,
    MmsResponseLimits, OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    RcbSession, c_void, limits, rcb_current, state, tick,
};
use openiec61850_mms::{
    caller_ied::rcb::{
        CallerRcbMetadataCapture, CallerRcbMetadataError, CallerRcbMetadataLimits,
        CallerRcbMetadataPhase, rcb_metadata_data_set,
    },
    variable_access::ObjectName,
};

/// Immutable whole-capture quotas. Four responses are decoded but only checked scalars/counts retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaRcbMetadataConfig {
    /// Nonzero complete dataset bound, at most 4096 members.
    pub maximum_members: usize,
    /// Cumulative complete MMS bytes for RptID, DatSet, ConfRev and dataset attributes.
    pub maximum_total_bytes: usize,
}
/// Metadata capture state. Values are published only in phase 5 while the source remains current.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaRcbMetadataProgress {
    /// 1 RptID, 2 DatSet, 3 ConfRev, 4 dataset attributes, 5 ready, 6 failed.
    pub phase: u32,
    /// Exact original capture operation pending, 0/1.
    pub has_pending: u32,
    /// Original pending ID, otherwise zero.
    pub invoke_id: u32,
    /// Fixed original capture deadline.
    pub deadline_ms: u64,
    /// Accepted complete response bytes, including envelopes.
    pub accepted_response_bytes: usize,
    /// Validated ConfRev, zero unless ready.
    pub configuration_revision: u32,
    /// Validated complete dataset size, zero unless ready.
    pub member_count: usize,
    /// Continuous original association/model evidence, not a peer authentication claim.
    pub evidence: super::super::OpenIec61850ArenaSettingEvidence,
}
pub(super) type Metadata = CallerRcbMetadataCapture;
fn phase(capture: &Metadata) -> u32 {
    match capture.phase() {
        CallerRcbMetadataPhase::ReportId => 1,
        CallerRcbMetadataPhase::DataSet => 2,
        CallerRcbMetadataPhase::ConfigurationRevision => 3,
        CallerRcbMetadataPhase::Members => 4,
        CallerRcbMetadataPhase::Ready => 5,
        CallerRcbMetadataPhase::Failed => 6,
    }
}
fn progress(capture: &Metadata, session: &RcbSession) -> OpenIec61850ArenaRcbMetadataProgress {
    let ready = capture.metadata();
    OpenIec61850ArenaRcbMetadataProgress {
        phase: phase(capture),
        has_pending: u32::from(capture.pending().is_some()),
        invoke_id: capture.pending().unwrap_or(0),
        deadline_ms: capture.deadline_ms(),
        accepted_response_bytes: capture.accepted_response_bytes(),
        configuration_revision: ready.map_or(0, |m| m.configuration_revision),
        member_count: ready.map_or(0, |m| m.member_count),
        evidence: session.evidence,
    }
}
fn data_set(session: &RcbSession, maximum: usize) -> Option<ObjectName<'_>> {
    rcb_metadata_data_set(session.common(), maximum).ok()
}
/// Bind a continuous original association/model lease before the first subscription request.
/// The binding cannot be refreshed; loss latches failure and preserves original pending IDs.
/// # Safety
/// Exclusive original client; callback/context stable outside the region until RCB end and every
/// derived report region's deinit. No unwind, reentry or mutation of either region from callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_engineering(
    arena: *mut c_void,
    length: usize,
    binding: OpenIec61850ArenaSettingEngineering,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(r) = &mut s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if r.engineering.is_some()
        || r.lifecycle.phase() != CallerRcbPhase::ReadEnabled
        || r.lifecycle.pending().is_some()
        || r.metadata.is_some()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let e = match Engineering::new(binding, arena, length) {
        Ok(e) => e,
        Err(status) => return status,
    };
    r.evidence = binding.expected;
    r.engineering = Some(e);
    0
}
/// Begin one capture on this Active subscription; no independent client, request or I/O is created.
/// Requires engineering attached before startup. Only domain/item DatSet references are supported.
/// No refresh/retry/recapture replaces a completed or failed source; recreate the subscription explicitly.
/// # Safety
/// Exclusive original client; aligned writable output disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_metadata_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaRcbMetadataConfig,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
) -> i32 {
    if !output(arena, length, out)
        || !(1..=4096).contains(&config.maximum_members)
        || config.maximum_total_bytes == 0
    {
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
    let maximum = limits(s).max_identifier_length;
    let Some(r) = s.rcb.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if r.lifecycle.phase() != CallerRcbPhase::Active
        || r.lifecycle.pending().is_some()
        || r.metadata.is_some()
        || r.engineering.is_none()
        || s.awaiting_data
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if data_set(r, maximum).is_none() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok(capture) = Metadata::new(
        CallerRcbMetadataLimits {
            maximum_members: config.maximum_members,
            maximum_response_bytes: config.maximum_total_bytes,
        },
        deadline_ms,
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(progress(&capture, r));
    }
    r.metadata = Some(capture);
    0
}
/// Queue exactly one readback step with an explicit original invocation and unchanged deadline.
/// Admission refusal preserves phase, ID and whole-capture byte accounting.
/// # Safety
/// Exclusive original client and writable aligned output outside the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_metadata_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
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
    let bounds = limits(s);
    let Some(r) = s.rcb.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(m) = r.metadata.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if r.lifecycle.phase() != CallerRcbPhase::Active
        || s.awaiting_data
        || m.preflight(now_ms).is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = r.metadata.as_ref() else {
        return FAILED;
    };
    let variables;
    let request = if m.phase() == CallerRcbMetadataPhase::Members {
        let Some(name) = data_set(r, bounds.max_identifier_length) else {
            return FAILED;
        };
        BorrowedMmsRequest::GetNamedVariableListAttributes(name)
    } else {
        let Ok(reference) = r.reference() else {
            return FAILED;
        };
        let Some(field) = m.attribute(reference) else {
            return FAILED;
        };
        let Ok(name) = reference.attribute_into(field, bounds.max_identifier_length, s.item) else {
            return FAILED;
        };
        variables = [BorrowedVariableSpecification {
            name,
            alternate_access: None,
        }];
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables,
            )),
        })
    };
    if s.runner
        .queue::<Infallible>(id, m.deadline_ms(), request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = r.metadata.as_mut() else {
        return FAILED;
    };
    if m.admit(id, now_ms).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    unsafe {
        if let Some(m) = &r.metadata {
            out.write(progress(m, r));
        }
    }
    0
}
/// Validate a full exact-ID response and continuous lease before retiring the original operation.
/// Malformed, wrong-service/ID and quota refusals preserve DATA and pending ownership for recovery.
/// A definitive access failure or changed RptID/DatSet retires that exact ID and fails the source.
/// # Safety
/// Exclusive original client; writable aligned output disjoint from the entire region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Full original-service/identity/semantic/quota preflight precedes retirement"
)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_metadata_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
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
    let Some(r) = s.rcb.as_ref() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(m) = r.metadata.as_ref() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(id) = m.pending() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.runner.pending_operation(id) != Some(m.operation()) {
        return FAILED;
    }
    bounds.max_items = m.limits().maximum_members;
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok(reference) = r.reference() else {
        return FAILED;
    };
    let Ok(ack) = m.observe(reference, r.common(), payload, bounds) else {
        return FAILED;
    };
    let failure = ack.failure();
    // Continuous original-source evidence is checked after full shared response preflight.
    if !rcb_current(s, now_ms) {
        return FAILED;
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
    s.awaiting_data = false;
    let Some(r) = s.rcb.as_mut() else {
        return FAILED;
    };
    let Some(m) = r.metadata.as_mut() else {
        return FAILED;
    };
    let committed = m.acknowledge(ack);
    match failure {
        Some(CallerRcbMetadataError::Denied(code)) => {
            r.failure = 1;
            r.denied = code;
            r.lifecycle.fail();
        }
        Some(CallerRcbMetadataError::ConfigurationMismatch) => {
            r.failure = 3;
            r.lifecycle.fail();
        }
        Some(_) => {
            s.terminal = FAILED;
            return FAILED;
        }
        None if committed.is_err() => {
            s.terminal = FAILED;
            return FAILED;
        }
        None => {}
    }
    unsafe {
        if let Some(m) = &r.metadata {
            out.write(progress(m, r));
        }
    }
    if failure.is_some() { FAILED } else { 0 }
}
/// Inspect capture/recovery; expired/lost evidence hides completed publication and latches failure.
/// # Safety
/// Exclusive original client; writable aligned output disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_metadata_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    rcb_current(s, s.last_now);
    let Some(r) = &s.rcb else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(m) = &r.metadata else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(m, r));
    }
    0
}
/// Internal source identity used by a derived retained report region.
pub(in crate::arena_client) fn source_current(
    s: &mut ArenaState,
    epoch: u64,
    model: u64,
    generation: u64,
) -> bool {
    if s.terminal != 0 || s.runner.phase() != MmsPhase::Associated {
        return false;
    }
    if generation == s.rcb_generation {
        return s
            .rcb
            .as_mut()
            .is_some_and(|r| session_source_current(r, s.last_now, epoch, model));
    }
    super::pool::parked_source_current(s, epoch, model, generation)
}
pub(super) fn session_source_current(r: &mut RcbSession, now: u64, epoch: u64, model: u64) -> bool {
    if r.evidence.association_epoch != epoch || r.evidence.model_version != model {
        return false;
    }
    super::session_current(r, now)
        && r.engineering.is_some()
        && matches!(
            r.lifecycle.phase(),
            CallerRcbPhase::Active | CallerRcbPhase::GeneralInterrogation
        )
        && r.metadata
            .as_ref()
            .is_some_and(|m| m.phase() == CallerRcbMetadataPhase::Ready)
}

/// Initialize a retained report stream directly from ready original-owner metadata.
/// Exact RptID/DatSet/ConfRev/member count and association epoch are copied; no detached profile
/// or alternate connection can route into this stream. Source loss revokes future publications.
/// # Safety
/// Original client and zeroed report region are mutually disjoint/private/stable. Client memory
/// and engineering callback/context must remain allocated until report deinit, even after client
/// deinit. Never reinitialize a source with reused association/model identifiers. Serialize both
/// regions; no callback reentry/unwind/mutation. Query current report layout before allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_report_init(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    report: *mut c_void,
    report_length: usize,
    config: super::super::OpenIec61850ArenaReportConfig,
) -> i32 {
    use super::super::{OpenIec61850ArenaReportBinding, ranges_overlap};
    if ranges_overlap(client.cast(), client_length, report.cast(), report_length) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(client, client_length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let Some(r) = s.rcb.as_ref() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !matches!(
        r.lifecycle.phase(),
        CallerRcbPhase::Active | CallerRcbPhase::GeneralInterrogation
    ) || r.engineering.is_none()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = r
        .metadata
        .as_ref()
        .filter(|m| m.phase() == CallerRcbMetadataPhase::Ready)
    else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if config.class != r.progress().class
        || config.maximum_members < m.metadata().map_or(0, |ready| ready.member_count)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let binding = OpenIec61850ArenaReportBinding {
        report_id: r.report.text().as_ptr(),
        report_id_length: r.report.text().len(),
        data_set: r.data_set.text().as_ptr(),
        data_set_length: r.data_set.text().len(),
        has_configuration_revision: 1,
        configuration_revision: m.metadata().map_or(0, |ready| ready.configuration_revision),
        member_count: m.metadata().map_or(0, |ready| ready.member_count),
        epoch: r.evidence.association_epoch,
    };
    let result = unsafe {
        super::super::openiec61850_arena_report_init(report, report_length, config, binding)
    };
    if result != 0 {
        return result;
    }
    unsafe {
        super::super::reports::bind_source(
            report,
            report_length,
            client,
            client_length,
            r.evidence,
            s.rcb_generation,
        );
    }
    0
}

/// Initialize one bounded FIFO from ready metadata and the live original RCB source.
/// Uses the existing router/queue engine with exactly one stream. Class, RptID, DatSet,
/// ConfRev, member count, epoch and private RCB generation come from that source.
/// Source loss or RCB replacement irreversibly hides all queued/partial publications.
/// # Safety
/// Same original-source lifetime, serialization and disjoint fixed-region obligations as
/// rcb_report_init; query report_router_layout and keep client memory/context live until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_report_router_init(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    report: *mut c_void,
    report_length: usize,
    config: super::super::OpenIec61850ArenaReportRouterConfig,
) -> i32 {
    use super::super::{
        OpenIec61850ArenaReportBinding, OpenIec61850ArenaReportRouteBinding, ReportSource,
        bind_router_source, openiec61850_arena_report_router_init, ranges_overlap,
    };
    if config.maximum_streams != 1
        || ranges_overlap(client.cast(), client_length, report.cast(), report_length)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(client, client_length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let Some(r) = s.rcb.as_ref() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !matches!(
        r.lifecycle.phase(),
        CallerRcbPhase::Active | CallerRcbPhase::GeneralInterrogation
    ) || r.engineering.is_none()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(ready) = r
        .metadata
        .as_ref()
        .filter(|m| m.phase() == CallerRcbMetadataPhase::Ready)
        .and_then(openiec61850_mms::caller_ied::rcb::CallerRcbMetadataCapture::metadata)
    else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if config.maximum_members < ready.member_count {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let binding = OpenIec61850ArenaReportRouteBinding {
        class: r.progress().class,
        binding: OpenIec61850ArenaReportBinding {
            report_id: r.report.text().as_ptr(),
            report_id_length: r.report.text().len(),
            data_set: r.data_set.text().as_ptr(),
            data_set_length: r.data_set.text().len(),
            has_configuration_revision: 1,
            configuration_revision: ready.configuration_revision,
            member_count: ready.member_count,
            epoch: r.evidence.association_epoch,
        },
    };
    let source = ReportSource {
        client,
        length: client_length,
        evidence: r.evidence,
        generation: s.rcb_generation,
    };
    let status = unsafe {
        openiec61850_arena_report_router_init(
            report,
            report_length,
            config,
            &raw const binding,
            1,
            source.evidence.association_epoch,
        )
    };
    if status == 0 {
        unsafe { bind_router_source(report, report_length, source) };
    }
    status
}
