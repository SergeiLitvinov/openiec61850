//! Explicit GI recovery snapshot, never reconnecting or purging the buffer.

use super::{BrcbSession, BrcbValue, lifecycle};
use crate::ied::ClientIdentity as Arc;
use crate::{
    client::{MmsClientState, rcb::UrcbValue},
    ied::{
        IedClient,
        blocking::IedError,
        report_data::ReportClass,
        report_monitor::{ReportMonitor, ReportMonitorConfig, ReportUpdate},
    },
    variable_access::information_report::OwnedInformationReport,
};
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};
/// One bounded buffered delivery/recovery turn.
pub enum BrcbSnapshotEvent {
    /// No transport progress.
    WouldBlock,
    /// Transport, acknowledgement, matching partial report or recovery advanced.
    Progress,
    /// Unrelated report to route to the application's handler.
    InformationReport(OwnedInformationReport),
    /// Complete observed report; any issued GI must have its Write acknowledged.
    Complete {
        /// Renewed original-client subscription ownership.
        session: BrcbSession,
        /// Detached complete update; resynchronized distinguishes a replacement GI baseline.
        update: ReportUpdate,
    },
}
/// Fixed original identity/deadline and bounded explicit GI attempts. Drive only
/// this operation until terminal. Abandon unfinished state or destroy its client;
/// Drop alone cannot cancel. Failure disconnects without purge/rollback/replay.
pub struct BrcbSnapshotContinuation<E> {
    identity: Arc<()>,
    session: Option<BrcbSession>,
    wait: crate::ied::report_wait::ReportWait,
    initial_id: u32,
    terminal: bool,
    error: PhantomData<E>,
}
impl BrcbSession {
    /// Borrow an inline report handler for a blocking adapter on the original client.
    /// Validate before borrowing the client mutably; install the returned handler only
    /// on that client's adapter. The session stays borrowed until the handler is dropped,
    /// preventing ownership transfer or baseline replacement during observation.
    /// No I/O, clock access or recovery request occurs here. Capture uses the same
    /// bounded slot as observe_report; unconsumed overflow requires explicit GI recovery.
    /// # Errors
    /// Different or inactive session. An unmonitored session simply ignores reports.
    pub fn report_handler<S: ByteStream>(
        &self,
        client: &IedClient<S>,
    ) -> Result<impl FnMut(&OwnedInformationReport) -> bool + '_, &'static str> {
        if !self.active || !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different or inactive BRCB report session");
        }
        Ok(move |report: &OwnedInformationReport| {
            self.monitor
                .as_ref()
                .is_some_and(|monitor| monitor.ingest(report))
        })
    }
    /// Seed a fresh resumed session from its previously consumed complete report,
    /// without I/O. The acknowledged subscription resume EntryID must match exactly.
    /// Call only after reconciling ownership/configuration on the resumed peer; this
    /// seeds continuity checks, not proof of continuity. Gap/ConfRev/overflow still
    /// requires GI. An established monitor cannot be rewound with this method.
    /// # Errors
    /// Wrong/busy/inactive client, no matching acknowledged resume or incompatible report.
    pub fn restore_report_baseline<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        config: ReportMonitorConfig,
        report: &crate::ied::report_data::IedReport,
    ) -> Result<[u8; 8], IedError<S::Error>> {
        if !self.active
            || !Arc::ptr_eq(&self.identity, &client.control_identity)
            || client.has_suspended_control()
            || client.state() != MmsClientState::Ready
            || self.monitor.is_some()
            || self.resume_entry.is_none()
            || self.resume_entry != report.entry_id
            || config.report_id != self.report_id
            || config.class != ReportClass::Buffered
            || config.data_set != self.data_set
        {
            return Err(IedError::Invalid(
                "no matching fresh buffered resume session",
            ));
        }
        let monitor = ReportMonitor::new(
            config,
            client
                .mms_mut()
                .information_report_limits()
                .ok_or(IedError::Invalid("report opt-in required"))?,
        )
        .map_err(IedError::Invalid)?;
        let entry = monitor.resume_from(report).map_err(IedError::Invalid)?;
        self.monitor = Some(monitor);
        self.resume_entry = None;
        Ok(entry)
    }
    /// Queue explicit GI without I/O. Config must match this buffered subscription
    /// and include the exact data-set layout. Use subscription config.managed(true).
    /// Accepted begin transfers session ownership; local refusal preserves it.
    /// A malformed matching report may require another explicit bounded GI attempt.
    /// # Errors
    /// Wrong/inactive/busy client, mismatched monitor configuration or queue failure.
    pub fn begin_snapshot<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        config: ReportMonitorConfig,
        deadline: u64,
    ) -> Result<BrcbSnapshotContinuation<S::Error>, IedError<S::Error>> {
        if !self.active
            || !Arc::ptr_eq(&self.identity, &client.control_identity)
            || client.has_suspended_control()
            || client.state() != MmsClientState::Ready
            || !config.report_id.eq(&self.report_id)
            || config.class != ReportClass::Buffered
            || config.data_set != self.data_set
        {
            return Err(IedError::Invalid(
                "wrong, inactive or mismatched BRCB snapshot session",
            ));
        }
        let maximum = config.max_recoveries;
        let monitor = ReportMonitor::new(
            config,
            client
                .mms_mut()
                .information_report_limits()
                .ok_or(IedError::Invalid("report opt-in required"))?,
        )
        .map_err(IedError::Invalid)?;
        monitor.arm_snapshot();
        let id = client.begin_brcb_write(
            &self.reference,
            &BrcbValue::Common(UrcbValue::GeneralInterrogation(true)),
            deadline,
        )?;
        let mut session = lifecycle::owned_session(
            client,
            self.reference.clone(),
            self.reserved,
            self.report_id.clone(),
            self.data_set.clone(),
        );
        session.monitor = Some(monitor.clone());
        self.active = false;
        Ok(BrcbSnapshotContinuation {
            identity: self.identity.clone(),
            session: Some(session),
            wait: crate::ied::report_wait::ReportWait::new(
                monitor,
                id,
                deadline,
                1,
                maximum,
                false,
                ReportClass::Buffered,
            ),
            initial_id: id,
            terminal: false,
            error: PhantomData,
        })
    }
    /// Observe raw reports from this original client during other operations, without I/O.
    /// Matching reports occupy one bounded slot; unconsumed overflow requires GI recovery.
    /// # Errors
    /// Wrong/inactive session. Unrelated or not-yet-monitored reports return false.
    pub fn observe_report<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        report: &OwnedInformationReport,
    ) -> Result<bool, &'static str> {
        if !self.active || !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different or inactive BRCB report session");
        }
        Ok(self
            .monitor
            .as_ref()
            .is_some_and(|monitor| monitor.ingest(report)))
    }
    /// Last consumed entry ID, not proof of continuity on another association.
    pub fn last_entry_id(&self) -> Option<[u8; 8]> {
        self.monitor.as_ref().and_then(ReportMonitor::last_entry_id)
    }
    /// Wait for the next complete report using the baseline established by begin_snapshot.
    /// No I/O at start; GI is queued only when the retained monitor requires recovery.
    /// Accepted begin transfers ownership, Complete returns it. Drive only this operation.
    /// # Errors
    /// Missing initial baseline, wrong/inactive/busy client or queue failure.
    pub fn begin_next_report<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        deadline: u64,
    ) -> Result<BrcbSnapshotContinuation<S::Error>, IedError<S::Error>> {
        if !self.active
            || !Arc::ptr_eq(&self.identity, &client.control_identity)
            || client.has_suspended_control()
            || client.state() != MmsClientState::Ready
            || client.mms_mut().information_report_limits().is_none()
        {
            return Err(IedError::Invalid(
                "wrong, inactive or busy buffered report session",
            ));
        }
        let monitor = self
            .monitor
            .clone()
            .ok_or(IedError::Invalid("establish a buffered snapshot first"))?;
        let maximum = monitor.maximum_recoveries();
        let recover = monitor.recovery_needed();
        let id = if recover {
            let id = client.begin_brcb_write(
                &self.reference,
                &BrcbValue::Common(UrcbValue::GeneralInterrogation(true)),
                deadline,
            )?;
            monitor.arm_snapshot();
            id
        } else {
            0
        };
        let mut session = lifecycle::owned_session(
            client,
            self.reference.clone(),
            self.reserved,
            self.report_id.clone(),
            self.data_set.clone(),
        );
        session.monitor = Some(monitor.clone());
        self.active = false;
        Ok(BrcbSnapshotContinuation {
            identity: self.identity.clone(),
            session: Some(session),
            wait: crate::ied::report_wait::ReportWait::new(
                monitor,
                id,
                deadline,
                usize::from(recover),
                maximum,
                !recover,
                ReportClass::Buffered,
            ),
            initial_id: id,
            terminal: false,
            error: PhantomData,
        })
    }
}
impl<E> BrcbSnapshotContinuation<E> {
    /// First GI Write ID, unchanged by bounded recovery attempts.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Dispose unfinished original association; terminal abandonment is a no-op.
    /// # Errors
    /// Wrong client, leaving both clients untouched.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different BRCB snapshot client");
        }
        if !self.terminal {
            client.disconnect();
            self.session = None;
            self.terminal = true;
        }
        Ok(())
    }
    /// One shared RP/BR report turn; original BRCB token/source checks remain local.
    /// # Errors
    /// Wrong/terminal client, unexpected/negative reply, resource exhaustion or stop.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<BrcbSnapshotEvent, IedError<E>> {
        if self.terminal || !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err(IedError::Invalid("wrong or completed BRCB snapshot"));
        }
        let reference = &self
            .session
            .as_ref()
            .ok_or(IedError::Invalid("missing BRCB session"))?
            .reference;
        let outcome = self.wait.poll(client, context, now, |client, deadline| {
            client.begin_brcb_write(
                reference,
                &BrcbValue::Common(UrcbValue::GeneralInterrogation(true)),
                deadline,
            )
        });
        match outcome {
            Ok(crate::ied::report_wait::Event::WouldBlock) => Ok(BrcbSnapshotEvent::WouldBlock),
            Ok(crate::ied::report_wait::Event::Progress) => Ok(BrcbSnapshotEvent::Progress),
            Ok(crate::ied::report_wait::Event::InformationReport(report)) => {
                Ok(BrcbSnapshotEvent::InformationReport(report))
            }
            Ok(crate::ied::report_wait::Event::Complete(update)) => {
                let session = self
                    .session
                    .take()
                    .ok_or(IedError::Invalid("missing BRCB session"))?;
                self.terminal = true;
                Ok(BrcbSnapshotEvent::Complete { session, update })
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
