//! Explicit bounded BRCB setup/resume and release, without waiting or replay.
use super::{BrcbReference, BrcbValue as V};
use crate::ied::ClientIdentity as Arc;
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use crate::{
    client::{MmsClientEvent, MmsClientState, rcb::UrcbValue},
    ied::{IedClient, blocking::IedError, reports::UrcbSubscriptionConfig},
    runner::ReadResult,
    variable_access::{WriteResult, information_report::OwnedInformationReport},
};
use alloc::collections::VecDeque;
use alloc::string::String;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};
enum Step {
    Verify(V),
    Write(V),
}
/// One caller-driven lifecycle turn. No partial activation is published.
pub enum BrcbLifecycleEvent {
    /// No transport progress is currently possible.
    WouldBlock,
    /// Transport or one acknowledged step advanced.
    Progress,
    /// Forward immediately to the application's bounded report handler.
    InformationReport(OwnedInformationReport),
    /// Full setup or release acknowledged once; not proof of report delivery.
    Complete(BrcbLifecycleResult),
}
/// Full acknowledged lifecycle outcome.
pub enum BrcbLifecycleResult {
    /// Reporting enabled after explicit configuration/resume and optional reservation.
    Activated(BrcbSession),
    /// Reporting disabled and this session's reservation released where acquired.
    Released,
}
/// Move-only active subscription ownership on the original client.
/// Poll/route reports on that client. Release explicitly, or destroy the client
/// before dropping unresolved ownership. Drop alone performs no I/O/disconnection.
/// A disconnected buffered reservation may remain until server-side expiry.
pub struct BrcbSession {
    pub(super) identity: Arc<()>,
    pub(super) reference: BrcbReference,
    pub(super) reserved: bool,
    pub(super) report_id: String,
    pub(super) data_set: String,
    pub(super) active: bool,
    pub(super) monitor: Option<crate::ied::report_monitor::ReportMonitor>,
    pub(super) resume_entry: Option<[u8; 8]>,
}
impl BrcbSession {
    /// Configured report identity; use the existing monitor with an explicit policy.
    pub fn report_id(&self) -> &str {
        &self.report_id
    }
    /// Whether this token still owns an active subscription.
    pub fn active(&self) -> bool {
        self.active
    }
    /// Queue disable and optional reservation release without I/O. No purge or replay.
    /// On accepted begin, ownership moves to the continuation. Wrong/busy clients
    /// preserve this token; release failure disconnects with uncertain remote state.
    /// # Errors
    /// Wrong original association, inactive token, suspended control or queue failure.
    pub fn begin_release<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        deadline_ms: u64,
    ) -> Result<BrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        if !self.active
            || !Arc::ptr_eq(&self.identity, &client.control_identity)
            || client.has_suspended_control()
            || client.state() != MmsClientState::Ready
        {
            return Err(IedError::Invalid("wrong, busy or inactive BRCB session"));
        }
        let mut steps = VecDeque::from([Step::Write(V::Common(UrcbValue::ReportEnabled(false)))]);
        if self.reserved {
            steps.push_back(Step::Write(V::ReservationTime(0)));
        }
        let mut continuation = BrcbLifecycleContinuation::new(
            client,
            self.reference.clone(),
            steps,
            None,
            deadline_ms,
        );
        continuation.queue(client)?;
        continuation.initial_id = continuation.invoke_id;
        self.active = false;
        Ok(continuation)
    }
}
/// Owned original-client/deadline operation over a bounded explicit step plan.
/// Abandon unfinished state before dropping it, or destroy its original client.
/// Ordinary pre-mutation refusal/mismatch preserves Ready. Once any mutation is
/// queued, all failures disconnect: acknowledged writes are not rolled back and
/// buffered reservations may survive until expiry. No implicit cleanup/retry/purge.
pub struct BrcbLifecycleContinuation<E> {
    identity: Arc<()>,
    reference: BrcbReference,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    steps: VecDeque<Step>,
    session: Option<BrcbSession>,
    mutating: bool,
    terminal: bool,
    error: PhantomData<E>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue initial inactive-state verification without I/O. Requires opted-in reports.
    /// Resume verifies all six configuration fields before ownership mutations;
    /// fresh setup writes all six. Reservation is explicit (-1 or positive seconds).
    /// EntryID resume and enable are acknowledged; no implicit GI or purge is issued.
    /// # Errors
    /// Invalid configuration/reservation, suspended control, report opt-in or queue failure.
    pub fn begin_brcb_subscription(
        &mut self,
        reference: &BrcbReference,
        config: UrcbSubscriptionConfig,
        reservation_seconds: Option<i16>,
        resume: Option<[u8; 8]>,
        deadline_ms: u64,
    ) -> Result<BrcbLifecycleContinuation<S::Error>, IedError<S::Error>> {
        if self.has_suspended_control()
            || self.mms_mut().information_report_limits().is_none()
            || reservation_seconds.is_some_and(|v| v == 0 || v < -1)
        {
            return Err(IedError::Invalid(
                "invalid BRCB reservation, control state or report opt-in",
            ));
        }
        let report_id = config.report_id.clone();
        let data_set = config.data_set.clone();
        let values = [
            UrcbValue::DataSet(config.data_set),
            UrcbValue::ReportId(config.report_id),
            UrcbValue::OptionalFields(config.optional_fields),
            UrcbValue::TriggerOptions(config.trigger_options),
            UrcbValue::BufferTime(config.buffer_time_ms),
            UrcbValue::IntegrityPeriod(config.integrity_period_ms),
        ];
        for value in &values {
            value
                .as_write()
                .map_err(crate::client::MmsClientError::ReportControl)?;
        }
        let mut steps = VecDeque::from([Step::Verify(V::Common(UrcbValue::ReportEnabled(false)))]);
        if resume.is_some() {
            for value in &values {
                steps.push_back(Step::Verify(V::Common(value.clone())));
            }
        }
        if let Some(seconds) = reservation_seconds {
            steps.push_back(Step::Write(V::ReservationTime(seconds)));
        }
        if let Some(entry) = resume {
            steps.push_back(Step::Write(V::EntryId(entry)));
        } else {
            for value in values {
                steps.push_back(Step::Write(V::Common(value)));
            }
        }
        steps.push_back(Step::Write(V::Common(UrcbValue::ReportEnabled(true))));
        let session = BrcbSession {
            identity: self.control_identity.clone(),
            reference: reference.clone(),
            reserved: reservation_seconds.is_some(),
            report_id,
            data_set,
            active: true,
            monitor: None,
            resume_entry: resume,
        };
        let mut continuation = BrcbLifecycleContinuation::new(
            self,
            reference.clone(),
            steps,
            Some(session),
            deadline_ms,
        );
        continuation.queue(self)?;
        continuation.initial_id = continuation.invoke_id;
        Ok(continuation)
    }
}
impl<E> BrcbLifecycleContinuation<E> {
    fn new<S: ByteStream<Error = E>>(
        client: &IedClient<S>,
        reference: BrcbReference,
        steps: VecDeque<Step>,
        session: Option<BrcbSession>,
        deadline: u64,
    ) -> Self {
        Self {
            identity: client.control_identity.clone(),
            reference,
            initial_id: 0,
            invoke_id: 0,
            deadline,
            steps,
            session,
            mutating: false,
            terminal: false,
            error: PhantomData,
        }
    }
    /// Original request ID, stable across internal step IDs.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    fn discard(&mut self) {
        self.terminal = true;
        self.steps.clear();
        self.session = None;
    }
    /// Dispose unfinished operation and transport; terminal abandonment is a no-op.
    /// # Errors
    /// Wrong original client, without changing either association.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different BRCB lifecycle client");
        }
        if !self.terminal {
            client.disconnect();
            self.discard();
        }
        Ok(())
    }
    fn queue<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), IedError<E>> {
        self.invoke_id = match self
            .steps
            .front()
            .ok_or(IedError::Invalid("missing BRCB step"))?
        {
            Step::Verify(value) => {
                client.begin_brcb_read(&self.reference, value.attribute(), self.deadline)?
            }
            Step::Write(value) => {
                let id = client.begin_brcb_write(&self.reference, value, self.deadline)?;
                self.mutating = true;
                id
            }
        };
        Ok(())
    }
    /// One client turn and at most one subsequent request, without waiting.
    /// Original deadline cannot be extended; Complete is emitted once.
    /// # Errors
    /// Identity/terminal state, malformed response, verification, peer refusal or stop.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<BrcbLifecycleEvent, IedError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) || self.terminal {
            return Err(IedError::Invalid("wrong or completed BRCB lifecycle"));
        }
        let context = context.with_deadline(self.deadline);
        let outcome = (|| {
            let event = client.poll(context, now_ms)?;
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => return Ok(BrcbLifecycleEvent::WouldBlock),
                MmsClientEvent::Progress => return Ok(BrcbLifecycleEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    return Ok(BrcbLifecycleEvent::InformationReport(report));
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    return Err(IedError::Negative(result));
                }
                MmsClientEvent::Read {
                    invoke_id,
                    mut results,
                } if invoke_id == self.invoke_id
                    && matches!(self.steps.front(), Some(Step::Verify(_))) =>
                {
                    if results.len() != 1 {
                        return Err(IedError::Invalid("unexpected BRCB verification count"));
                    }
                    let value = match results.remove(0) {
                        ReadResult::Success(v) => v,
                        ReadResult::Failure(code) => return Err(IedError::Access(code)),
                    };
                    let Some(Step::Verify(expected)) = self.steps.front() else {
                        unreachable!()
                    };
                    if V::from_data(expected.attribute(), value).map_err(IedError::Invalid)?
                        != *expected
                    {
                        return Err(IedError::Invalid(
                            "BRCB active or resume configuration differs",
                        ));
                    }
                }
                MmsClientEvent::Write { invoke_id, results }
                    if invoke_id == self.invoke_id
                        && matches!(self.steps.front(), Some(Step::Write(_))) =>
                {
                    match results.as_slice() {
                        [WriteResult::Success] => {}
                        [WriteResult::Failure(code)] => return Err(IedError::Access(*code)),
                        _ => return Err(IedError::Invalid("unexpected BRCB write count")),
                    }
                }
                _ => {
                    client.disconnect();
                    return Err(IedError::Invalid("unexpected BRCB lifecycle response"));
                }
            }
            self.steps.pop_front();
            if self.steps.is_empty() {
                self.terminal = true;
                let result = self.session.take().map_or(
                    BrcbLifecycleResult::Released,
                    BrcbLifecycleResult::Activated,
                );
                return Ok(BrcbLifecycleEvent::Complete(result));
            }
            self.queue(client)?;
            Ok(BrcbLifecycleEvent::Progress)
        })();
        if outcome.is_err() {
            if self.mutating
                || matches!(outcome, Err(IedError::Client(_)))
                || client.state() != MmsClientState::Ready
            {
                client.disconnect();
            }
            self.discard();
        }
        outcome
    }
}
#[cfg(feature = "std")]
pub(super) fn blocking<S: ByteStream>(
    client: &mut BlockingIedClient<'_, S>,
    mut lifecycle: BrcbLifecycleContinuation<S::Error>,
    context: OperationContext<'_>,
) -> Result<BrcbLifecycleResult, IedError<S::Error>> {
    loop {
        match lifecycle.poll(client.client, context, context.now_ms())? {
            BrcbLifecycleEvent::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            BrcbLifecycleEvent::Progress => {}
            BrcbLifecycleEvent::InformationReport(report) => {
                let Some(handler) = &mut client.reports else {
                    lifecycle
                        .abandon(client.client)
                        .map_err(IedError::Invalid)?;
                    return Err(IedError::Invalid("report handler required"));
                };
                handler(report);
            }
            BrcbLifecycleEvent::Complete(result) => return Ok(result),
        }
    }
}
pub(super) fn owned_session<S: ByteStream>(
    client: &IedClient<S>,
    reference: BrcbReference,
    reserved: bool,
    report_id: String,
    data_set: String,
) -> BrcbSession {
    BrcbSession {
        identity: client.control_identity.clone(),
        reference,
        reserved,
        report_id,
        data_set,
        active: true,
        monitor: None,
        resume_entry: None,
    }
}
