//! SCL report activation over the shared preflight and report lifecycle continuations.
use super::{
    AsyncIedClient, IedError, IedWake, MmsClientError,
    compound::{Continuation, Step},
};
use crate::ied::{
    IedClient,
    brcb::BrcbSession,
    reports::{UrcbSession, UrcbSubscriptionConfig},
    scl_inputs::{
        SclInputProjectionEvent, SclInputProjectionSnapshot, SclReportInputs, SclReportPreflight,
        SclReportPreflightEvent, SclReportReference,
    },
    scl_values::{InputProjectionLimits, InputValueProjection},
};
use openiec61850_platform::{ByteStream, OperationContext};
/// Move-only original-association report session. Release through the corresponding adapter.
pub enum SclReportSession {
    /// Unbuffered lease.
    Unbuffered(UrcbSession),
    /// Buffered lease.
    Buffered(BrcbSession),
}
impl<S: ByteStream> Continuation<S> for SclReportPreflight<S::Error> {
    type Output = ();
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<()>, IedError<S::Error>> {
        Ok(match self.poll(client, context, context.now_ms())? {
            SclReportPreflightEvent::WouldBlock => Step::Pending,
            SclReportPreflightEvent::Progress => Step::Progress,
            SclReportPreflightEvent::InformationReport(report) => Step::Report(report),
            SclReportPreflightEvent::Complete(()) => Step::Complete(()),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        self.abandon(client)
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Observe checked live schemas and compile typed named/indexed extraction on the original
    /// association. Shared preflight brackets schema reads; no remote lock is inferred.
    /// Pending future Drop disposes the original client through the common owner guard.
    /// # Errors
    /// Source/configuration/schema, access/resource, transport, cancellation or deadline.
    pub async fn scl_input_value_projection(
        &mut self,
        plan: &SclReportInputs,
        limits: InputProjectionLimits,
        context: OperationContext<'_>,
    ) -> Result<InputValueProjection, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = plan.begin_value_projection(self.client, limits, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Observe current RCB.DatSet/RptID and ConfRev/membership before and after live member
    /// type queries. Shared original-client continuation/deadline; no configuration writes.
    /// Dropping a pending future disposes the original association through the common guard.
    /// # Errors
    /// Invalid expected identity, binding/source/schema, resource, report handler or transport/stop.
    pub async fn scl_report_binding_projection(
        &mut self,
        plan: &SclReportInputs,
        report_id: &str,
        limits: InputProjectionLimits,
        context: OperationContext<'_>,
    ) -> Result<InputValueProjection, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = plan.begin_report_binding_projection(
            self.client,
            report_id,
            limits,
            context.deadline_ms(),
        )?;
        self.compound(operation, context).await
    }
    /// Read live ConfRev/membership/ConfRev, then acknowledge explicit report activation.
    /// The original association, inline report handler and fixed deadline cover all steps.
    /// Dropping a pending future abandons its original client; no release/replay is inferred.
    /// Completion does not lock remote configuration; monitor subsequent changes.
    /// # Errors
    /// Missing handler, mismatched configuration, metadata/access, lifecycle or stop failure.
    pub async fn scl_report_subscription(
        &mut self,
        plan: &SclReportInputs,
        config: UrcbSubscriptionConfig,
        reservation_seconds: Option<i16>,
        resume: Option<[u8; 8]>,
        context: OperationContext<'_>,
    ) -> Result<SclReportSession, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        if self.reports.is_none() || config.data_set != plan.data_set() {
            return Err(IedError::Invalid(
                "SCL report configuration or missing handler",
            ));
        }
        if matches!(plan.reference(), SclReportReference::Unbuffered(_))
            && (reservation_seconds.is_some() || resume.is_some())
        {
            return Err(IedError::Invalid("buffered options on unbuffered input"));
        }
        let operation = plan.begin_preflight(self.client, context.deadline_ms())?;
        self.compound(operation, context).await?;
        match plan.reference() {
            SclReportReference::Unbuffered(reference) => self
                .urcb_subscription(reference, config, context)
                .await
                .map(SclReportSession::Unbuffered),
            SclReportReference::Buffered(reference) => self
                .brcb_subscription(reference, config, reservation_seconds, resume, context)
                .await
                .map(SclReportSession::Buffered),
        }
    }
}
impl<S: ByteStream> Continuation<S> for SclInputProjectionSnapshot<S::Error> {
    type Output = InputValueProjection;
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<Self::Output>, IedError<S::Error>> {
        Ok(match self.poll(client, context, context.now_ms())? {
            SclInputProjectionEvent::WouldBlock => Step::Pending,
            SclInputProjectionEvent::Progress => Step::Progress,
            SclInputProjectionEvent::InformationReport(report) => Step::Report(report),
            SclInputProjectionEvent::Complete(projection) => Step::Complete(projection),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        self.abandon(client)
    }
}
