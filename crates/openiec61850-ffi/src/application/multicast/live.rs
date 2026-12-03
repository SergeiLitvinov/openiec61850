//! Operation 29 uses the existing client polling/diagnostic contract.
use super::{
    Diagnostic, MonotonicClock, OpenIec61850IedClient, OpenIec61850SclMulticastAdmission,
    OpenIec61850SclMulticastLimits, OpenIec61850SclMulticastSource, OperationContext,
    ProjectionReason, ProjectionStage, STATE, boundary, distinct, handle, output, scalar,
};
use crate::application::{OpenIec61850ClientEvent, deadline, polling};
use openiec61850_mms::ied::IedError;
use openiec61850_server::multicast::SclMulticastSchemaEvent as Event;
pub(in crate::application) struct PendingMulticast {
    operation: Box<openiec61850_server::multicast::SclMulticastSchemaSnapshot<std::io::Error>>,
    cancellation: std::sync::Arc<openiec61850_platform::CancellationToken>,
}
/// Queue read-only source-qualified GO/MS observation, operation=29, invoke_id=0. Requires
/// idle Ready client and no unclaimed multicast admission. Full metadata/membership brackets
/// type queries; explicit quotas and one original timeout apply. No writes/enable/reconnect.
/// Keep the source owner active through use; destroying it revokes this pending operation.
/// Existing poll_event/report sink/cancellation and scl_projection_diagnostic APIs apply.
/// A completion emits once; take/discard its admission before starting another observation.
/// Argument/busy/result refusal preserves prior result and diagnostic. Failure publishes no
/// partial admission. Other completed projection results are independent.
/// # Safety
/// Distinct exclusive live client/source; callbacks bounded, non-reentrant/non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_multicast_admission(
    client: *mut OpenIec61850IedClient,
    source: *mut OpenIec61850SclMulticastSource,
    limits: OpenIec61850SclMulticastLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        distinct(client, source)?;
        let limits = limits.checked()?;
        let source = unsafe { handle(source)? };
        let live = unsafe { handle(client)? };
        polling::require_idle(live)?;
        if live.scl_multicast_result.is_some() {
            return Err(STATE);
        }
        let end = deadline(&live.clock, timeout_ms)?;
        let context = OperationContext::new(end, &live.clock, live.cancellation.as_ref());
        context.checkpoint().map_err(|stop| {
            let error: IedError<std::io::Error> =
                openiec61850_mms::client::MmsClientError::Stopped(stop).into();
            live.scl_projection_diagnostic =
                Some(Diagnostic::from_error(ProjectionStage::Admission, &error));
            live.failure.record(error)
        })?;
        if !source.source.is_current() {
            live.scl_projection_diagnostic = Some(Diagnostic::new(
                ProjectionStage::Admission,
                ProjectionReason::SourceRetired,
                "retired multicast source",
            ));
            return Err(STATE);
        }
        if source.source.members() > limits.projection.max_members
            || source.source.inputs().len() > limits.projection.max_inputs
        {
            live.scl_projection_diagnostic = Some(Diagnostic::new(
                ProjectionStage::Admission,
                ProjectionReason::Quota,
                "multicast admission counts exceed quota",
            ));
            return Err(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let operation = source
            .source
            .begin(&mut live.client, limits, end)
            .map_err(|error| {
                live.scl_projection_diagnostic =
                    Some(Diagnostic::from_error(ProjectionStage::Admission, &error));
                live.failure.record(error)
            })?;
        polling::register(live, 29, 0, end);
        live.scl_projection_diagnostic = None;
        live.scl_multicast = Some(PendingMulticast {
            operation: Box::new(operation),
            cancellation: live.cancellation.clone(),
        });
        Ok(())
    })
}
impl OpenIec61850IedClient {
    pub(in crate::application) fn poll_scl_multicast(
        &mut self,
    ) -> Result<OpenIec61850ClientEvent, i32> {
        let pending = self.pending.ok_or(STATE)?;
        let mut operation = self.scl_multicast.take().ok_or(STATE)?;
        let context = OperationContext::new(
            pending.deadline,
            &self.clock,
            operation.cancellation.as_ref(),
        );
        let event = match operation
            .operation
            .poll(&mut self.client, context, self.clock.now_ms())
        {
            Err(error) => {
                self.scl_projection_diagnostic = Some(
                    operation
                        .operation
                        .diagnostic()
                        .cloned()
                        .unwrap_or_else(|| {
                            Diagnostic::from_error(ProjectionStage::Admission, &error)
                        }),
                );
                return Ok(self.complete(pending, Err(error)));
            }
            Ok(Event::Complete(admission)) => {
                self.scl_multicast_result = Some(OpenIec61850SclMulticastAdmission {
                    admission: Some(admission),
                });
                return Ok(self.complete(pending, Ok(())));
            }
            Ok(Event::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(Event::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(Event::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    self.scl_projection_diagnostic = Some(Diagnostic::new(
                        ProjectionStage::Admission,
                        ProjectionReason::ReportHandler,
                        "multicast schema report handler required",
                    ));
                    let _ = operation.operation.abandon(&mut self.client);
                    return Ok(self.complete(
                        pending,
                        Err(IedError::Invalid(
                            "multicast schema report handler required",
                        )),
                    ));
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.scl_multicast = Some(operation);
        Ok(event)
    }
}
/// Transfer the complete admission once. Client destruction afterwards does not erase
/// historical data but prevents its original-association applicability. No I/O.
/// Failed/busy/absent result preserves out and retained result.
/// # Safety
/// Exclusive client; writable aligned out disjoint from all client storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_scl_multicast_admission(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850SclMulticastAdmission,
) -> i32 {
    boundary(|| {
        scalar(client, out)?;
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(STATE);
        }
        let value = client.scl_multicast_result.take().ok_or(STATE)?;
        unsafe { output(out, value) }
    })
}
/// Discard an unclaimed complete admission. Does not interrupt pending operations or do I/O.
/// # Safety
/// Exclusive live client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_discard_scl_multicast_admission(
    client: *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(STATE);
        }
        client.scl_multicast_result = None;
        Ok(())
    })
}
