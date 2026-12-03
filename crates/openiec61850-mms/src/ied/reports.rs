//! Association-owned unbuffered subscription lifecycle with acknowledged configuration.
//! Drop never performs network I/O: unfinished subscriptions disconnect to release ownership.
#[cfg(feature = "std")]
use super::blocking::IedError;
use crate::client::rcb::{ReportOptions, TriggerOptions};
#[cfg(feature = "std")]
use crate::client::rcb::{UrcbReference, UrcbValue};
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use alloc::string::String;
mod delivery;
mod polling;
pub use delivery::{UrcbSnapshotContinuation, UrcbSnapshotEvent};
#[cfg(feature = "std")]
use openiec61850_platform::{ByteStream, OperationContext};
pub use polling::{
    UrcbLifecycleContinuation, UrcbLifecycleEvent, UrcbLifecycleResult, UrcbSession,
};

/// Complete intended URCB configuration; optional fields/trigger bits use checked typed values.
#[derive(Clone, Debug)]
pub struct UrcbSubscriptionConfig {
    /// Exact wire data-set reference.
    pub data_set: String,
    /// Report identity used by the peer.
    pub report_id: String,
    /// Selected report optional fields.
    pub optional_fields: ReportOptions,
    /// Enabled report triggers.
    pub trigger_options: TriggerOptions,
    /// Buffer time in milliseconds.
    pub buffer_time_ms: u32,
    /// Integrity period in milliseconds.
    pub integrity_period_ms: u32,
}
/// Exclusive subscription ownership on this connection. There is no reconnect/replay.
/// A dropped or failed subscription disconnects the association; explicit unsubscribe
/// disables reporting and releases reservation before making the client reusable.
#[cfg(feature = "std")]
pub struct UrcbSubscription<'s, 'a, S: ByteStream> {
    client: &'s mut BlockingIedClient<'a, S>,
    session: UrcbSession,
}
#[cfg(feature = "std")]
impl<'a, S: ByteStream> BlockingIedClient<'a, S> {
    /// Reserve, configure and enable an initially inactive/unreserved URCB.
    /// All configuration is validated before mutation and every write is acknowledged.
    /// Requires an installed report handler. No GI completion or report interpretation is implied.
    /// # Errors
    /// Existing owner/enabled reporting, invalid configuration, access denial, cancellation
    /// or partial configuration failure. Once reservation starts, failures disconnect.
    pub fn subscribe_urcb<'s>(
        &'s mut self,
        reference: &UrcbReference,
        config: UrcbSubscriptionConfig,
        context: OperationContext<'_>,
    ) -> Result<UrcbSubscription<'s, 'a, S>, IedError<S::Error>> {
        if self.reports.is_none() {
            return Err(IedError::Invalid(
                "install report handler before subscribing",
            ));
        }
        let operation =
            self.client
                .begin_urcb_profile(reference, config, context.deadline_ms(), true)?;
        let UrcbLifecycleResult::Active(session) = drive_urcb(self, operation, context)? else {
            return Err(IedError::Invalid("unexpected URCB release"));
        };
        Ok(UrcbSubscription {
            client: self,
            session,
        })
    }
}
#[cfg(feature = "std")]
impl<'a, S: ByteStream> UrcbSubscription<'_, 'a, S> {
    /// Deliver a complete report, automatically establishing/recovering a GI snapshot.
    /// Requires a monitor installed before subscription and a configuration prepared with managed().
    /// # Errors
    /// Wrong monitor, bounded recovery exhaustion, report failure, cancellation or timeout.
    pub fn next_report(
        &mut self,
        monitor: &super::report_monitor::ReportMonitor,
        context: OperationContext<'_>,
    ) -> Result<super::report_monitor::ReportUpdate, IedError<S::Error>> {
        if !monitor.matches(
            self.session.report_id(),
            super::report_data::ReportClass::Unbuffered,
        ) {
            return Err(IedError::Invalid("monitor does not match subscription"));
        }
        let reference = self.session.reference().clone();
        self.client
            .next_monitored_report(monitor, context, |client, context| {
                client.write_urcb(&reference, &UrcbValue::GeneralInterrogation(true), context)
            })
    }
    /// Perform other synchronous requests while the installed handler receives interleaved reports.
    pub fn client_mut(&mut self) -> &mut BlockingIedClient<'a, S> {
        self.client
    }
    /// Request GI and await its write acknowledgement. The report is asynchronous and must
    /// be correlated by the application; acknowledgement is not report completion.
    /// # Errors
    /// Service, ownership, deadline or transport failure; request is never replayed.
    pub fn general_interrogation(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let operation = self
            .session
            .begin_gi(self.client.client, context.deadline_ms())?;
        let UrcbLifecycleResult::Active(session) = drive_urcb(self.client, operation, context)?
        else {
            return Err(IedError::Invalid("unexpected URCB release"));
        };
        self.session = session;
        Ok(())
    }
    /// Disable reporting, then release reservation, using one fixed deadline.
    /// # Errors
    /// Failure drops the association instead of silently retaining reservation.
    pub fn unsubscribe(mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        let operation = self
            .session
            .begin_release(self.client.client, context.deadline_ms())?;
        match drive_urcb(self.client, operation, context)? {
            UrcbLifecycleResult::Released => Ok(()),
            UrcbLifecycleResult::Active(_) => Err(IedError::Invalid("unexpected URCB activation")),
        }
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> Drop for UrcbSubscription<'_, '_, S> {
    fn drop(&mut self) {
        if self.session.active() {
            self.client.client.disconnect();
        }
    }
}

impl UrcbSubscriptionConfig {
    /// Enable the optional fields and GI trigger required for managed continuity recovery.
    /// Buffered subscriptions additionally carry EntryID and overflow indication.
    #[must_use]
    pub fn managed(mut self, buffered: bool) -> Self {
        self.optional_fields = self.optional_fields.with_recovery_fields(buffered);
        self.trigger_options = self.trigger_options.with_gi();
        self
    }
}

#[cfg(feature = "std")]
fn drive_urcb<S: ByteStream>(
    adapter: &mut BlockingIedClient<'_, S>,
    mut operation: UrcbLifecycleContinuation<S::Error>,
    context: OperationContext<'_>,
) -> Result<UrcbLifecycleResult, IedError<S::Error>> {
    loop {
        match operation.poll(adapter.client, context, context.now_ms())? {
            UrcbLifecycleEvent::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            UrcbLifecycleEvent::Progress => {}
            UrcbLifecycleEvent::InformationReport(report) => {
                let Some(handler) = &mut adapter.reports else {
                    operation
                        .abandon(adapter.client)
                        .map_err(IedError::Invalid)?;
                    return Err(IedError::Invalid("report handler required"));
                };
                handler(report);
            }
            UrcbLifecycleEvent::Complete(result) => return Ok(result),
        }
    }
}
