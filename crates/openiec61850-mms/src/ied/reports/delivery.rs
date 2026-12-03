//! Original URCB ownership over the shared RP/BR report wait engine.
use super::UrcbSession;
use crate::{
    client::{MmsClientState, rcb::UrcbValue},
    ied::{
        ClientIdentity, IedClient,
        blocking::IedError,
        report_data::ReportClass,
        report_monitor::{ReportMonitor, ReportMonitorConfig, ReportUpdate},
        report_wait::{Event, ReportWait},
    },
    variable_access::information_report::OwnedInformationReport,
};
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};
/// One original-source unbuffered report turn; no partial snapshot publication.
#[allow(
    clippy::large_enum_variant,
    reason = "Return original owned token and whole update inline without a new allocation"
)]
pub enum UrcbSnapshotEvent {
    /// Transport cannot currently progress.
    WouldBlock,
    /// Transport, matching segment or acknowledged GI advanced.
    Progress,
    /// Unrelated report for the application's bounded handler.
    InformationReport(OwnedInformationReport),
    /// Whole observed report and any issued GI acknowledged.
    Complete {
        /// Renewed original-client token.
        session: UrcbSession,
        /// Complete observed update, not an atomic remote process snapshot.
        update: ReportUpdate,
    },
}
/// One fixed-deadline original-client report/GI continuation using the common owned engine.
/// Abandon unfinished state before Drop, or destroy its original client. No Drop I/O.
pub struct UrcbSnapshotContinuation<E> {
    identity: ClientIdentity<()>,
    session: Option<UrcbSession>,
    wait: ReportWait,
    initial_id: u32,
    terminal: bool,
    error: PhantomData<E>,
}
impl UrcbSession {
    fn validate_report<S: ByteStream>(
        &self,
        client: &IedClient<S>,
    ) -> Result<(), IedError<S::Error>> {
        if !self.active
            || !ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
            || client.has_suspended_control()
            || client.state() != MmsClientState::Ready
        {
            return Err(IedError::Invalid(
                "wrong, busy or inactive URCB report session",
            ));
        }
        Ok(())
    }
    fn transfer<E>(
        &mut self,
        monitor: ReportMonitor,
        id: u32,
        deadline: u64,
        recover: bool,
    ) -> UrcbSnapshotContinuation<E> {
        let maximum = monitor.maximum_recoveries();
        let session = UrcbSession {
            identity: self.identity.clone(),
            reference: self.reference.clone(),
            config: self.config.clone(),
            lifecycle: self.lifecycle,
            active: true,
            monitor: Some(monitor.clone()),
        };
        self.active = false;
        UrcbSnapshotContinuation {
            identity: self.identity.clone(),
            session: Some(session),
            wait: ReportWait::new(
                monitor,
                id,
                deadline,
                usize::from(recover),
                maximum,
                !recover,
                ReportClass::Unbuffered,
            ),
            initial_id: id,
            terminal: false,
            error: PhantomData,
        }
    }
    /// Admit explicit GI for a configured eight-bit URCB report stream.
    /// Full RptID/DatSet/class/layout preflight precedes GI and token transfer.
    /// # Errors
    /// Wrong/busy/inactive source, monitor/class mismatch, missing report opt-in or queue failure.
    pub fn begin_snapshot<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        config: ReportMonitorConfig,
        deadline: u64,
    ) -> Result<UrcbSnapshotContinuation<S::Error>, IedError<S::Error>> {
        self.validate_report(client)?;
        if config.class != ReportClass::Unbuffered
            || config.report_id != self.config.report_id
            || config.data_set != self.config.data_set
        {
            return Err(IedError::Invalid("URCB monitor mismatch"));
        }
        let monitor = ReportMonitor::new(
            config,
            client
                .mms_mut()
                .information_report_limits()
                .ok_or(IedError::Invalid("report opt-in required"))?,
        )
        .map_err(IedError::Invalid)?;
        monitor.arm_snapshot();
        let id = client.mms_mut().write_urcb(
            &self.reference,
            &UrcbValue::GeneralInterrogation(true),
            deadline,
        )?;
        Ok(self.transfer(monitor, id, deadline, true))
    }
    /// Await the next whole report from an established baseline; no I/O at start unless recovery.
    /// Existing overflow/gap rules issue only bounded GI. Accepted begin transfers token ownership.
    /// # Errors
    /// Missing baseline/opt-in, wrong/busy/inactive source or GI admission failure.
    pub fn begin_next_report<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        deadline: u64,
    ) -> Result<UrcbSnapshotContinuation<S::Error>, IedError<S::Error>> {
        self.validate_report(client)?;
        if client.mms_mut().information_report_limits().is_none() {
            return Err(IedError::Invalid("report opt-in required"));
        }
        let monitor = self
            .monitor
            .clone()
            .ok_or(IedError::Invalid("establish URCB snapshot first"))?;
        let recover = monitor.recovery_needed();
        let id = if recover {
            let id = client.mms_mut().write_urcb(
                &self.reference,
                &UrcbValue::GeneralInterrogation(true),
                deadline,
            )?;
            monitor.arm_snapshot();
            id
        } else {
            0
        };
        Ok(self.transfer(monitor, id, deadline, recover))
    }
    /// Capture a report from this original client during other operations; no I/O or implicit GI.
    /// # Errors
    /// Wrong/inactive token; detached input alone never authenticates source.
    pub fn observe_report<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        report: &OwnedInformationReport,
    ) -> Result<bool, &'static str> {
        if !self.active || !ClientIdentity::ptr_eq(&self.identity, &client.control_identity) {
            return Err("wrong or inactive URCB report session");
        }
        Ok(self.monitor.as_ref().is_some_and(|m| m.ingest(report)))
    }
}
impl<E> UrcbSnapshotContinuation<E> {
    /// First GI invocation; zero for ordinary report-only waiting.
    pub const fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Abandon the original unfinished association, without wire release or rollback.
    /// # Errors
    /// Wrong client; both clients remain unchanged.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !ClientIdentity::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different URCB report client");
        }
        if !self.terminal {
            client.disconnect();
            self.session = None;
            self.terminal = true;
        }
        Ok(())
    }
    /// One shared report/GI turn with original identity and unchanged deadline.
    /// Early matching reports await positive GI acknowledgement; no partial output.
    /// # Errors
    /// Wrong/terminal source, GI refusal, layout/segment/recovery budgets, transport or stop.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<UrcbSnapshotEvent, IedError<E>> {
        if self.terminal || !ClientIdentity::ptr_eq(&self.identity, &client.control_identity) {
            return Err(IedError::Invalid("wrong or completed URCB snapshot"));
        }
        let reference = &self
            .session
            .as_ref()
            .ok_or(IedError::Invalid("missing URCB session"))?
            .reference;
        match self.wait.poll(client, context, now, |client, deadline| {
            Ok(client.mms_mut().write_urcb(
                reference,
                &UrcbValue::GeneralInterrogation(true),
                deadline,
            )?)
        }) {
            Ok(Event::WouldBlock) => Ok(UrcbSnapshotEvent::WouldBlock),
            Ok(Event::Progress) => Ok(UrcbSnapshotEvent::Progress),
            Ok(Event::InformationReport(report)) => {
                Ok(UrcbSnapshotEvent::InformationReport(report))
            }
            Ok(Event::Complete(update)) => {
                let session = self
                    .session
                    .take()
                    .ok_or(IedError::Invalid("missing URCB session"))?;
                self.terminal = true;
                Ok(UrcbSnapshotEvent::Complete { session, update })
            }
            Err(error) => {
                client.disconnect();
                self.session = None;
                self.terminal = true;
                Err(error)
            }
        }
    }
}
