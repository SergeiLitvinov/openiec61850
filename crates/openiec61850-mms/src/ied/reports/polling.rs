//! Owned URCB binding of the shared pure lifecycle; no executor, sleeps or new wire engine.
use super::UrcbSubscriptionConfig;
use crate::{
    caller_ied::rcb::{
        CallerRcbAttribute, CallerRcbLifecycle, CallerRcbPhase, CallerRcbPolicy, CallerRcbRecovery,
        CallerUrcbConfig, planned_rcb_attribute, planned_rcb_value, validate_rcb_configuration,
    },
    client::{
        MmsClientEvent, MmsClientState,
        rcb::{UrcbReference, UrcbValue},
    },
    ied::{ClientIdentity, IedClient, blocking::IedError},
    runner::OwnedData,
    variable_access::{WriteResult, information_report::OwnedInformationReport},
};
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};

/// One bounded original-association URCB turn.
pub enum UrcbLifecycleEvent {
    /// Transport cannot progress.
    WouldBlock,
    /// Transport or acknowledged lifecycle step advanced.
    Progress,
    /// Unsolicited report; route to a bounded application handler.
    InformationReport(OwnedInformationReport),
    /// Entire explicit operation acknowledged, emitted once.
    Complete(UrcbLifecycleResult),
}
/// Acknowledged setup/GI/release result; GI acknowledgement is not report delivery.
pub enum UrcbLifecycleResult {
    /// Original subscription ownership returned after enable or explicit GI acknowledgement.
    Active(UrcbSession),
    /// Disable and reservation release acknowledged.
    Released,
}
/// Move-only original-client URCB lease. Release explicitly; Drop performs no I/O.
/// Do not replace/reconnect its original association while ownership is active.
pub struct UrcbSession {
    pub(super) identity: ClientIdentity<()>,
    pub(super) reference: UrcbReference,
    pub(super) config: UrcbSubscriptionConfig,
    pub(super) lifecycle: CallerRcbLifecycle,
    pub(super) active: bool,
    pub(super) monitor: Option<crate::ied::report_monitor::ReportMonitor>,
}
impl UrcbSession {
    #[cfg(feature = "std")]
    pub(super) fn reference(&self) -> &UrcbReference {
        &self.reference
    }
    /// Whether this token still owns the active lease.
    pub const fn active(&self) -> bool {
        self.active
    }
    /// Immutable configured RptID, not source authentication.
    pub fn report_id(&self) -> &str {
        &self.config.report_id
    }
    /// Immutable configured wire data-set reference.
    pub fn data_set(&self) -> &str {
        &self.config.data_set
    }
    fn begin<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        release: bool,
        deadline: u64,
    ) -> Result<UrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        if !self.active
            || !ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
            || client.has_suspended_control()
            || client.state() != MmsClientState::Ready
        {
            return Err(IedError::Invalid("wrong, busy or inactive URCB session"));
        }
        let mut lifecycle = self.lifecycle;
        if release {
            lifecycle.begin_unsubscribe(deadline)
        } else {
            lifecycle.begin_gi(deadline)
        }
        .map_err(|_| IedError::Invalid("inactive URCB lifecycle"))?;
        let mut operation = UrcbLifecycleContinuation {
            identity: self.identity.clone(),
            reference: self.reference.clone(),
            config: self.config.clone(),
            lifecycle,
            monitor: self.monitor.clone(),
            initial_id: 0,
            terminal: false,
            error: PhantomData,
        };
        operation.queue(client, 0)?;
        operation.initial_id = operation
            .lifecycle
            .pending()
            .ok_or(IedError::Invalid("missing URCB ID"))?;
        self.active = false;
        Ok(operation)
    }
    /// Queue disable/release on the original client. Refusal preserves token; admission transfers it.
    /// # Errors
    /// Wrong/inactive/busy client, deadline or admission failure.
    pub fn begin_release<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        deadline: u64,
    ) -> Result<UrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        self.begin(client, true, deadline)
    }
    /// Queue one explicit GI Write. Completion returns ownership, not a delivered report.
    /// # Errors
    /// Wrong/inactive/busy client, deadline or admission failure.
    pub fn begin_gi<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        deadline: u64,
    ) -> Result<UrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        self.begin(client, false, deadline)
    }
}
/// One original-client, fixed-deadline owned binding of shared URCB transitions.
/// Drive exclusively; abandon unfinished state on the original client before dropping it.
/// Failure after reservation/mutation disconnects; no replay or rollback is inferred.
pub struct UrcbLifecycleContinuation<E> {
    identity: ClientIdentity<()>,
    reference: UrcbReference,
    config: UrcbSubscriptionConfig,
    lifecycle: CallerRcbLifecycle,
    monitor: Option<crate::ied::report_monitor::ReportMonitor>,
    initial_id: u32,
    terminal: bool,
    error: PhantomData<E>,
}
fn config(c: &UrcbSubscriptionConfig) -> CallerUrcbConfig<'_> {
    CallerUrcbConfig {
        report_id: &c.report_id,
        data_set: &c.data_set,
        options: c.optional_fields,
        triggers: c.trigger_options,
        buffer_time: c.buffer_time_ms,
        integrity_period: c.integrity_period_ms,
    }
}
impl<S: ByteStream> IedClient<S> {
    /// Validate immutable configuration, queue initial RptEna Read without I/O, then poll setup.
    /// Shared URCB lifecycle checks disabled/unreserved before acknowledged reservation/config/enable.
    /// # Errors
    /// Invalid configuration, busy/suspended client, missing report opt-in or queue failure.
    pub fn begin_urcb_subscription(
        &mut self,
        reference: &UrcbReference,
        configuration: UrcbSubscriptionConfig,
        deadline: u64,
    ) -> Result<UrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        self.begin_urcb_profile(reference, configuration, deadline, false)
    }
    pub(crate) fn begin_urcb_profile(
        &mut self,
        reference: &UrcbReference,
        configuration: UrcbSubscriptionConfig,
        deadline: u64,
        allow_empty: bool,
    ) -> Result<UrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        if self.has_suspended_control()
            || self.state() != MmsClientState::Ready
            || self.mms_mut().information_report_limits().is_none()
        {
            return Err(IedError::Invalid(
                "busy URCB client or missing report opt-in",
            ));
        }
        let validate = if allow_empty {
            crate::caller_ied::rcb::validate_rcb_configuration_legacy
        } else {
            validate_rcb_configuration
        };
        validate(
            reference
                .caller_reference()
                .map_err(|_| IedError::Invalid("invalid URCB reference"))?,
            config(&configuration),
            None,
            64,
            64,
        )
        .map_err(|_| IedError::Invalid("invalid URCB configuration"))?;
        let mut operation = UrcbLifecycleContinuation {
            identity: self.control_identity.clone(),
            reference: reference.clone(),
            config: configuration,
            lifecycle: CallerRcbLifecycle::new(CallerRcbPolicy::Unbuffered, deadline),
            monitor: None,
            initial_id: 0,
            terminal: false,
            error: PhantomData,
        };
        operation.queue(self, 0)?;
        operation.initial_id = operation
            .lifecycle
            .pending()
            .ok_or(IedError::Invalid("missing URCB ID"))?;
        Ok(operation)
    }
}
impl<E> UrcbLifecycleContinuation<E> {
    /// Original first invocation, unchanged across subsequent requests.
    pub const fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Shared scalar recovery; not proof of peer ownership/rollback.
    pub const fn recovery(&self) -> CallerRcbRecovery {
        self.lifecycle.recovery()
    }
    /// Abandon only the original unfinished association; no remote release/rollback is sent.
    /// # Errors
    /// Wrong client; neither association changes.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !ClientIdentity::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different URCB client");
        }
        if !self.terminal {
            client.disconnect();
            self.lifecycle.fail();
            self.terminal = true;
        }
        Ok(())
    }
    fn queue<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        now: u64,
    ) -> Result<(), IedError<E>> {
        self.lifecycle
            .preflight::<E>(now)
            .map_err(|_| IedError::Invalid("URCB admission/deadline"))?;
        let CallerRcbAttribute::Unbuffered(attribute) = planned_rcb_attribute(&self.lifecycle)
            .map_err(|_| IedError::Invalid("invalid URCB plan"))?
        else {
            return Err(IedError::Invalid("wrong URCB class"));
        };
        let deadline = self.lifecycle.deadline_ms();
        let id = if self.lifecycle.reading() {
            client
                .mms_mut()
                .read_urcb(&self.reference, attribute, deadline)?
        } else {
            let mut scratch = [0; 3];
            let data = planned_rcb_value(&self.lifecycle, config(&self.config), None, &mut scratch)
                .map_err(|_| IedError::Invalid("invalid URCB value plan"))?
                .data();
            let value = UrcbValue::from_data(attribute, OwnedData::from_borrowed(&data.to_owned()))
                .map_err(crate::client::MmsClientError::ReportControl)?;
            client
                .mms_mut()
                .write_urcb(&self.reference, &value, deadline)?
        };
        self.lifecycle
            .admit::<E>(id, now)
            .map_err(|_| IedError::Invalid("URCB pending admission"))?;
        Ok(())
    }
    /// One original poll and at most one next admission. Reports do not extend the group deadline.
    /// Complete is emitted once; rejected pre-reservation checks preserve a Ready association.
    /// # Errors
    /// Identity/state, scalar/ID/service, reservation/refusal, resource/transport or stop failure.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<UrcbLifecycleEvent, IedError<E>> {
        if self.terminal || !ClientIdentity::ptr_eq(&self.identity, &client.control_identity) {
            return Err(IedError::Invalid("wrong or completed URCB operation"));
        }
        let context = context.with_deadline(self.lifecycle.deadline_ms());
        let outcome = (|| {
            let event = client.poll(context, now)?;
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            let id = self
                .lifecycle
                .pending()
                .ok_or(IedError::Invalid("missing URCB pending ID"))?;
            match event {
                MmsClientEvent::WouldBlock => return Ok(UrcbLifecycleEvent::WouldBlock),
                MmsClientEvent::Progress => return Ok(UrcbLifecycleEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    return Ok(UrcbLifecycleEvent::InformationReport(report));
                }
                MmsClientEvent::UrcbRead {
                    invoke_id,
                    attribute,
                    result,
                } if invoke_id == id && self.lifecycle.reading() => {
                    if planned_rcb_attribute(&self.lifecycle).ok()
                        != Some(CallerRcbAttribute::Unbuffered(attribute))
                    {
                        return Err(IedError::Invalid("unexpected URCB attribute"));
                    }
                    let value = result.map_err(IedError::Access)?;
                    if !matches!(
                        value,
                        UrcbValue::ReportEnabled(false) | UrcbValue::Reserved(false)
                    ) {
                        self.lifecycle
                            .retire::<E>(id)
                            .map_err(|_| IedError::Invalid("URCB retirement"))?;
                        return Err(IedError::Invalid("URCB enabled or reserved"));
                    }
                }
                MmsClientEvent::Write { invoke_id, results }
                    if invoke_id == id && !self.lifecycle.reading() =>
                {
                    match results.as_slice() {
                        [WriteResult::Success] => {}
                        [WriteResult::Failure(code)] => return Err(IedError::Access(*code)),
                        _ => return Err(IedError::Invalid("URCB acknowledgement count")),
                    }
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == id => {
                    return Err(IedError::Negative(result));
                }
                _ => {
                    client.disconnect();
                    return Err(IedError::Invalid("unexpected URCB response"));
                }
            }
            let phase = self
                .lifecycle
                .acknowledge::<E>(id)
                .map_err(|_| IedError::Invalid("URCB acknowledgement"))?;
            if matches!(phase, CallerRcbPhase::Active | CallerRcbPhase::Complete) {
                self.terminal = true;
                let result = if phase == CallerRcbPhase::Complete {
                    UrcbLifecycleResult::Released
                } else {
                    UrcbLifecycleResult::Active(UrcbSession {
                        identity: self.identity.clone(),
                        reference: self.reference.clone(),
                        config: self.config.clone(),
                        lifecycle: self.lifecycle,
                        active: true,
                        monitor: self.monitor.clone(),
                    })
                };
                return Ok(UrcbLifecycleEvent::Complete(result));
            }
            self.queue(client, now)?;
            Ok(UrcbLifecycleEvent::Progress)
        })();
        if outcome.is_err() {
            if self.lifecycle.recovery().mutation_possible
                || matches!(outcome, Err(IedError::Client(_)))
                || client.state() != MmsClientState::Ready
            {
                client.disconnect();
            }
            self.lifecycle.fail();
            self.terminal = true;
        }
        outcome
    }
}
