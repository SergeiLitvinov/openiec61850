//! Complete C SCL report workflow over shared Rust preflight and report lifecycles.
use super::{OpenIec61850SclReportInputs, SclReportInputs, SclReportReference};
use crate::application::transport::OwnedTransport;
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850BrcbSubscriptionConfig, OpenIec61850ClientEvent, OpenIec61850IedClient, boundary,
    deadline, handle, polling, text,
};
use openiec61850_mms::{
    client::rcb::{ReportOptions, TriggerOptions},
    ied::{
        IedClient,
        blocking::IedError,
        brcb::{BrcbLifecycleContinuation, BrcbLifecycleEvent, BrcbLifecycleResult, BrcbSession},
        reports::{
            UrcbLifecycleContinuation, UrcbLifecycleEvent, UrcbLifecycleResult, UrcbSession,
            UrcbSubscriptionConfig,
        },
        scl_inputs::{SclReportPreflight, SclReportPreflightEvent},
    },
    variable_access::information_report::OwnedInformationReport,
};
use openiec61850_platform::{MonotonicClock, OperationContext};
use std::io;

pub(in crate::application) struct Setup {
    preflight: SclReportPreflight<io::Error>,
    plan: SclReportInputs,
    config: UrcbSubscriptionConfig,
    reservation: Option<i16>,
    resume: Option<[u8; 8]>,
    deadline: u64,
}
pub(in crate::application) enum PendingSclReport {
    Preflight(Box<Setup>),
    Unbuffered(Box<UrcbLifecycleContinuation<io::Error>>),
    Buffered(Box<BrcbLifecycleContinuation<io::Error>>),
}
enum Turn {
    Idle,
    Progress,
    Report(OwnedInformationReport),
    Complete(Lease),
}
enum Lease {
    Unbuffered(UrcbSession),
    Buffered(BrcbSession),
    Released,
}
impl PendingSclReport {
    fn poll(
        &mut self,
        client: &mut IedClient<OwnedTransport>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<Turn, IedError<io::Error>> {
        Ok(match self {
            Self::Preflight(setup) => match setup.preflight.poll(client, context, now)? {
                SclReportPreflightEvent::WouldBlock => Turn::Idle,
                SclReportPreflightEvent::Progress => Turn::Progress,
                SclReportPreflightEvent::InformationReport(report) => Turn::Report(report),
                SclReportPreflightEvent::Complete(()) => {
                    let next = match setup.plan.reference() {
                        SclReportReference::Unbuffered(reference) => {
                            Self::Unbuffered(Box::new(client.begin_urcb_subscription(
                                reference,
                                setup.config.clone(),
                                setup.deadline,
                            )?))
                        }
                        SclReportReference::Buffered(reference) => {
                            Self::Buffered(Box::new(client.begin_brcb_subscription(
                                reference,
                                setup.config.clone(),
                                setup.reservation,
                                setup.resume,
                                setup.deadline,
                            )?))
                        }
                    };
                    *self = next;
                    Turn::Progress
                }
            },
            Self::Unbuffered(operation) => match operation.poll(client, context, now)? {
                UrcbLifecycleEvent::WouldBlock => Turn::Idle,
                UrcbLifecycleEvent::Progress => Turn::Progress,
                UrcbLifecycleEvent::InformationReport(report) => Turn::Report(report),
                UrcbLifecycleEvent::Complete(UrcbLifecycleResult::Active(session)) => {
                    Turn::Complete(Lease::Unbuffered(session))
                }
                UrcbLifecycleEvent::Complete(UrcbLifecycleResult::Released) => {
                    Turn::Complete(Lease::Released)
                }
            },
            Self::Buffered(operation) => match operation.poll(client, context, now)? {
                BrcbLifecycleEvent::WouldBlock => Turn::Idle,
                BrcbLifecycleEvent::Progress => Turn::Progress,
                BrcbLifecycleEvent::InformationReport(report) => Turn::Report(report),
                BrcbLifecycleEvent::Complete(BrcbLifecycleResult::Activated(session)) => {
                    Turn::Complete(Lease::Buffered(session))
                }
                BrcbLifecycleEvent::Complete(BrcbLifecycleResult::Released) => {
                    Turn::Complete(Lease::Released)
                }
            },
        })
    }
    fn abandon(&mut self, client: &mut IedClient<OwnedTransport>) {
        let _ = match self {
            Self::Preflight(setup) => setup.preflight.abandon(client),
            Self::Unbuffered(operation) => operation.abandon(client),
            Self::Buffered(operation) => operation.abandon(client),
        };
    }
}
/// Queue SCL live preflight followed by explicit URCB/BRCB activation, operation=25.
/// Requires an installed report sink and no active local report lease. All config spans
/// and the plan are copied. Plan may be destroyed immediately after successful admission.
/// Uses one timeout for all reads and acknowledged lifecycle steps; poll_event drives
/// at most one underlying poll per call. Complete reports invoke_id=0 for this compound group.
/// config is the common report configuration; URCB requires reserve=resume=0.
/// No remote snapshot, reconnect, replay, purge or inferred resume point is provided.
/// # Safety
/// Exclusive live client and plan; readable config spans disjoint from both allocations.
/// Report/transport/clock callback contexts remain live, bounded, non-reentrant/non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_report_subscription(
    client: *mut OpenIec61850IedClient,
    plan: *mut OpenIec61850SclReportInputs,
    config: OpenIec61850BrcbSubscriptionConfig,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if client.cast::<u8>() == plan.cast::<u8>() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let plan = unsafe { handle(plan)? }.plan.clone();
        if config.reserve > 1
            || config.resume > 1
            || (config.reserve == 0 && config.reservation_seconds != 0)
            || (config.reserve == 1
                && (config.reservation_seconds == 0 || config.reservation_seconds < -1))
            || (matches!(plan.reference(), SclReportReference::Unbuffered(_))
                && (config.reserve != 0 || config.resume != 0))
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let config_value = UrcbSubscriptionConfig {
            data_set: unsafe { text(config.data_set, 129)? },
            report_id: unsafe { text(config.report_id, 129)? },
            optional_fields: ReportOptions::from_wire(config.optional_fields)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            trigger_options: TriggerOptions::from_wire(config.trigger_options)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            buffer_time_ms: config.buffer_time_ms,
            integrity_period_ms: config.integrity_period_ms,
        };
        if config_value.data_set != plan.data_set() || config_value.report_id.is_empty() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        polling::require_idle(client)?;
        if client.report.is_none()
            || client.brcb_session.is_some()
            || client.scl_urcb_session.is_some()
        {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        polling::checkpoint(client, end)?;
        let preflight = plan
            .begin_preflight(&mut client.client, end)
            .map_err(|error| client.failure.record(error))?;
        polling::register(client, 25, 0, end);
        client.scl_report = Some(PendingSclReport::Preflight(Box::new(Setup {
            preflight,
            plan,
            config: config_value,
            reservation: (config.reserve == 1).then_some(config.reservation_seconds),
            resume: (config.resume == 1).then_some(config.entry_id),
            deadline: end,
        })));
        Ok(())
    })
}
/// Queue explicit disable/reservation release on the original active URCB/BRCB, operation=26.
/// Invalid/busy/admission failure preserves the local lease; admitted failures disconnect.
/// No purge or cleanup replay; destroy/close remains an abrupt ownership discard.
/// # Safety
/// Exclusive live client and live callback contexts as for subscription.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_scl_report_release(
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        polling::checkpoint(client, end)?;
        let (operation, id) = if let Some(mut session) = client.scl_urcb_session.take() {
            match session.begin_release(&mut client.client, end) {
                Ok(operation) => {
                    let id = operation.initial_invoke_id();
                    (PendingSclReport::Unbuffered(Box::new(operation)), id)
                }
                Err(error) => {
                    client.scl_urcb_session = Some(session);
                    return Err(client.failure.record(error));
                }
            }
        } else if let Some(mut session) = client.brcb_session.take() {
            match session.begin_release(&mut client.client, end) {
                Ok(operation) => {
                    let id = operation.initial_invoke_id();
                    (PendingSclReport::Buffered(Box::new(operation)), id)
                }
                Err(error) => {
                    client.brcb_session = Some(session);
                    return Err(client.failure.record(error));
                }
            }
        } else {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        };
        polling::register(client, 26, id, end);
        client.scl_report = Some(operation);
        Ok(())
    })
}
impl OpenIec61850IedClient {
    pub(in crate::application) fn poll_scl_report(
        &mut self,
    ) -> Result<OpenIec61850ClientEvent, i32> {
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut operation = self
            .scl_report
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let context =
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref());
        let turn = operation.poll(&mut self.client, context, self.clock.now_ms());
        let event = match turn {
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(Turn::Complete(lease)) => {
                match lease {
                    Lease::Unbuffered(session) => self.scl_urcb_session = Some(session),
                    Lease::Buffered(session) => self.brcb_session = Some(session),
                    Lease::Released => {
                        self.scl_urcb_session = None;
                        self.brcb_session = None;
                    }
                }
                return Ok(self.complete(pending, Ok(())));
            }
            Ok(Turn::Idle) => OpenIec61850ClientEvent::default(),
            Ok(Turn::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(Turn::Report(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    operation.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.scl_report = Some(operation);
        Ok(event)
    }
}
