//! Live preflight remains read-only; ownership mutation uses the existing report lifecycle.
use super::{SclReportInputs, SclReportReference};
use crate::ied::{
    blocking::{BlockingIedClient, IedError},
    brcb::BrcbSubscription,
    reports::{UrcbSubscription, UrcbSubscriptionConfig},
};
use openiec61850_platform::{ByteStream, OperationContext};

/// Original-association subscription; use its existing GI/report/release methods.
pub enum SclReportSubscription<'s, 'a, S: ByteStream> {
    /// Acknowledged unbuffered subscription.
    Unbuffered(UrcbSubscription<'s, 'a, S>),
    /// Acknowledged buffered subscription.
    Buffered(BrcbSubscription<'s, 'a, S>),
}
impl SclReportInputs {
    /// Check live ConfRev and exact ordered data-set membership, then reserve/configure/enable.
    /// Caller installs a bounded report handler first and supplies all report options explicitly.
    /// Buffered reservation/resume are explicit; unbuffered use rejects either parameter.
    /// Same caller deadline and original client cover all preflight and activation steps.
    /// No reconnect/replay or remote atomic snapshot is implied; monitor ConfRev/layout afterwards.
    /// # Errors
    /// Metadata/configuration mismatch, access, resource, deadline or lifecycle failure.
    /// Read-only preflight failure preserves ownership; mutation-stage failure uses normal teardown.
    pub fn subscribe<'s, 'a, S: ByteStream>(
        &self,
        client: &'s mut BlockingIedClient<'a, S>,
        config: UrcbSubscriptionConfig,
        reservation_seconds: Option<i16>,
        resume: Option<[u8; 8]>,
        context: OperationContext<'_>,
    ) -> Result<SclReportSubscription<'s, 'a, S>, IedError<S::Error>> {
        if config.data_set != self.wire_data_set || client.reports.is_none() {
            return Err(IedError::Invalid(
                "SCL report configuration or missing handler",
            ));
        }
        if matches!(self.reference, SclReportReference::Unbuffered(_))
            && (reservation_seconds.is_some() || resume.is_some())
        {
            return Err(IedError::Invalid("buffered options on unbuffered input"));
        }
        let mut operation = self.begin_preflight(client.client, context.deadline_ms())?;
        loop {
            match operation.poll(client.client, context, context.now_ms())? {
                super::SclReportPreflightEvent::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                super::SclReportPreflightEvent::Progress => {}
                super::SclReportPreflightEvent::InformationReport(report) => {
                    if let Some(handler) = &mut client.reports {
                        handler(report);
                    }
                }
                super::SclReportPreflightEvent::Complete(()) => break,
            }
        }
        match &self.reference {
            SclReportReference::Unbuffered(reference) => client
                .subscribe_urcb(reference, config, context)
                .map(SclReportSubscription::Unbuffered),
            SclReportReference::Buffered(reference) => client
                .subscribe_brcb(reference, config, reservation_seconds, resume, context)
                .map(SclReportSubscription::Buffered),
        }
    }
}
