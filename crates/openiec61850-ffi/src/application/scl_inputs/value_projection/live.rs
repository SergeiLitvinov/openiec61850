//! Caller-polled C schema observation through the shared original-client Rust operation.
use super::{
    OpenIec61850Bytes, OpenIec61850SclProjectionLimits, OpenIec61850SclReportInputs,
    OpenIec61850SclValueProjection, SclReportReference, Source, disjoint_output,
};
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ClientEvent, OpenIec61850IedClient, boundary, deadline, handle, output, polling,
    text,
};
use openiec61850_mms::ied::{
    blocking::IedError,
    report_data::ReportClass,
    scl_inputs::{SclInputProjectionEvent, SclInputProjectionSnapshot},
    scl_values::{
        InputProjectionLimits, ProjectionDiagnostic as D, ProjectionReason as R,
        ProjectionStage as S,
    },
};
use openiec61850_platform::{MonotonicClock, OperationContext};
pub(in crate::application) struct PendingSclProjection {
    operation: Box<SclInputProjectionSnapshot<std::io::Error>>,
    source: Source,
}
/// Queue read-only SCL schema observation, operation=27 and compound invoke_id=0.
/// ConfRev/ordered membership are checked before/after actual member type queries. All
/// reads use one original association/deadline, shared quotas and FCDA selection semantics.
/// report_id is the intended exact RptID for later projection, not an observed RptID claim.
/// No configuration/ownership/GI/write/remote lock is performed. Requires idle Ready client
/// and no unclaimed schema result. Plan/ID are copied and can be freed after admission.
/// poll_event drives one poll and at most one following query per call; take result after
/// successful completion. Cancellation/pending failure disconnects; complete mismatch may
/// leave Ready. Admission failure preserves any previously completed result.
/// # Safety
/// Distinct exclusive client/plan handles, readable ID disjoint from both. Existing inline
/// report/transport/clock callbacks stay live, bounded, non-reentrant/non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_value_projection(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| unsafe { start_projection(client, plan, report_id, timeout_ms, false, None) })
}
/// Queue read-only full report-binding/schema observation, operation=28, invoke_id=0.
/// The shared original-client operation reads current RCB.DatSet/RptID before and after
/// member types and compares exact expected SCL DataSet/report ID. ConfRev and complete
/// ordered membership also bracket type queries. No write/reservation/reconnect/remote lock.
/// Same poll/take/discard/diagnostic and original deadline contract as operation 27.
/// Success records actual identities and rcb_configuration_verified=1 as historical observation;
/// it does not establish future freshness or an atomic remote engineering snapshot.
/// # Safety
/// Same distinct exclusive client/plan and readable disjoint ID/callback contract as
/// begin_scl_value_projection; expected ID must be nonempty printable ASCII, at most 129 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_report_binding_projection(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| unsafe { start_projection(client, plan, report_id, timeout_ms, true, None) })
}
/// Queue operation 27 with explicit copied observation and value-projection quotas.
/// Same poll/take/diagnostic/ownership/deadline contract as begin_scl_value_projection.
/// Invalid/insufficient admission quotas queue no request; decoder quota failure may disconnect.
/// Successful projection retains these quotas for subsequent value batches.
/// # Safety
/// Same exclusive disjoint client/plan/ID and bounded callback contract as the default variant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_value_projection_with_limits(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    limits: OpenIec61850SclProjectionLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| unsafe {
        start_projection(client, plan, report_id, timeout_ms, false, Some(limits))
    })
}
/// Queue operation 28 with explicit copied quotas. Actual DatSet/RptID, ConfRev/membership
/// bracket all type queries on the original association and one original deadline.
/// No writes/reservation/reconnect; partial/failed observations never publish a verified handle.
/// Same result/diagnostic/callback contract as begin_scl_report_binding_projection.
/// Successful projection retains value quotas; defaults remain available in the original API.
/// # Safety
/// Same exclusive disjoint client/plan/ID and bounded callback contract as the default variant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_report_binding_projection_with_limits(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    limits: OpenIec61850SclProjectionLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| unsafe {
        start_projection(client, plan, report_id, timeout_ms, true, Some(limits))
    })
}
unsafe fn start_projection(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    timeout_ms: u32,
    binding: bool,
    limits: Option<OpenIec61850SclProjectionLimits>,
) -> Result<(), i32> {
    let live = unsafe { handle(client)? };
    let preserve = live.pending.is_some() || live.scl_projection_result.is_some();
    if !preserve {
        live.scl_projection_diagnostic = None;
    }
    let result = unsafe { begin_projection(client, plan, report_id, timeout_ms, binding, limits) };
    if let Err(status) = result {
        let live = unsafe { handle(client)? };
        if !preserve && live.scl_projection_diagnostic.is_none() {
            let reason = if status == OPENIEC61850_STATUS_INVALID_ARGUMENT {
                R::InvalidArgument
            } else {
                R::InvalidState
            };
            live.scl_projection_diagnostic = Some(D::new(
                S::Admission,
                reason,
                "SCL projection admission argument/state failure",
            ));
        }
    }
    result
}

unsafe fn begin_projection(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    timeout_ms: u32,
    binding: bool,
    limits: Option<OpenIec61850SclProjectionLimits>,
) -> Result<(), i32> {
    if crate::ranges_overlap(
        client.cast(),
        std::mem::size_of::<OpenIec61850IedClient>(),
        plan.cast(),
        std::mem::size_of::<OpenIec61850SclReportInputs>(),
    ) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let id = unsafe { text(report_id, 129)? };
    let plan = unsafe { handle(plan)? }.plan.clone();
    if id.is_empty()
        || plan.data_set().len() > 129
        || (binding && !id.bytes().all(|byte| (0x20..=0x7e).contains(&byte)))
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let class = match plan.reference() {
        SclReportReference::Unbuffered(_) => ReportClass::Unbuffered,
        SclReportReference::Buffered(_) => ReportClass::Buffered,
    };
    let client = unsafe { handle(client)? };
    polling::require_idle(client)?;
    if client.scl_projection_result.is_some() {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    }
    let limits = limits.map_or_else(
        || Ok(InputProjectionLimits::default()),
        OpenIec61850SclProjectionLimits::checked,
    )?;
    if plan.members() > limits.max_members || plan.inputs().len() > limits.max_inputs {
        client.scl_projection_diagnostic = Some(D::new(
            S::Admission,
            R::Quota,
            "SCL projection admission quota",
        ));
        return Err(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let end = deadline(&client.clock, timeout_ms)?;
    OperationContext::new(end, &client.clock, client.cancellation.as_ref())
        .checkpoint()
        .map_err(|stop| {
            let error: IedError<std::io::Error> =
                openiec61850_mms::client::MmsClientError::Stopped(stop).into();
            client.scl_projection_diagnostic = Some(D::from_error(S::Admission, &error));
            crate::OPENIEC61850_STATUS_OPERATION_FAILED
        })?;
    let operation = if binding {
        plan.begin_report_binding_projection(&mut client.client, &id, limits, end)
    } else {
        plan.begin_value_projection(&mut client.client, limits, end)
    }
    .map_err(|error| {
        client.scl_projection_diagnostic = Some(D::from_error(S::Admission, &error));
        client.failure.record(error)
    })?;
    polling::register(client, if binding { 28 } else { 27 }, 0, end);
    client.scl_projection_diagnostic = None;
    let source = Source::Report {
        id,
        data_set: plan.data_set().into(),
        revision: plan.configuration_revision(),
        class,
    };
    client.scl_projection = Some(PendingSclProjection {
        operation: Box::new(operation),
        source,
    });
    Ok(())
}
/// Transfer one completed schema result to an independent compiled projection handle.
/// Uses the existing columns/report/result APIs. No I/O; consumes once, and invalid/busy/
/// absent-result failure preserves output and any retained result. Client may be destroyed
/// after transfer; rebuild/re-admit the projection after source/schema/association changes.
/// # Safety
/// Exclusive live client; aligned writable output disjoint from all client-owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_scl_value_projection(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850SclValueProjection,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(client, out)? };
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let projection = client
            .scl_projection_result
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { output(out, projection) }
    })
}
/// Discard an unclaimed completed projection. No I/O; cannot interrupt a pending group.
/// # Safety
/// Exclusive live client, no concurrent/reentrant callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_discard_scl_value_projection(
    client: *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        client.scl_projection_result = None;
        Ok(())
    })
}
impl OpenIec61850IedClient {
    pub(in crate::application) fn poll_scl_projection(
        &mut self,
    ) -> Result<OpenIec61850ClientEvent, i32> {
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut operation = self
            .scl_projection
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let context =
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref());
        let event = match operation
            .operation
            .poll(&mut self.client, context, self.clock.now_ms())
        {
            Err(error) => {
                self.scl_projection_diagnostic = operation.operation.diagnostic().cloned();
                return Ok(self.complete(pending, Err(error)));
            }
            Ok(SclInputProjectionEvent::Complete(projection)) => {
                self.scl_projection_result = Some(OpenIec61850SclValueProjection {
                    projection,
                    source: operation.source,
                });
                return Ok(self.complete(pending, Ok(())));
            }
            Ok(SclInputProjectionEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(SclInputProjectionEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(SclInputProjectionEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    self.scl_projection_diagnostic = Some(D::new(
                        operation.operation.stage(),
                        R::ReportHandler,
                        "SCL schema report handler required",
                    ));
                    let _ = operation.operation.abandon(&mut self.client);
                    return Ok(self.complete(
                        pending,
                        Err(IedError::Invalid("SCL schema report handler required")),
                    ));
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.scl_projection = Some(operation);
        Ok(event)
    }
}
