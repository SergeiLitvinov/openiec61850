//! Shared owned RP/BR report/GI acknowledgement and bounded recovery, without session rebinding.
use super::{
    IedClient,
    blocking::IedError,
    report_data::ReportClass,
    report_monitor::{ReportMonitor, ReportUpdate},
};
use crate::{
    client::{MmsClientError, MmsClientEvent},
    variable_access::{WriteResult, information_report::OwnedInformationReport},
};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};
pub(super) enum Event {
    WouldBlock,
    Progress,
    InformationReport(OwnedInformationReport),
    Complete(ReportUpdate),
}
pub(super) struct ReportWait {
    class: ReportClass,
    monitor: ReportMonitor,
    invoke_id: u32,
    deadline: u64,
    attempts: usize,
    maximum: usize,
    acknowledged: bool,
}
impl ReportWait {
    pub fn new(
        monitor: ReportMonitor,
        id: u32,
        deadline: u64,
        attempts: usize,
        maximum: usize,
        acknowledged: bool,
        class: ReportClass,
    ) -> Self {
        Self {
            class,
            monitor,
            invoke_id: id,
            deadline,
            attempts,
            maximum,
            acknowledged,
        }
    }
    fn advance<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        gi: &mut impl FnMut(&mut IedClient<S>, u64) -> Result<u32, IedError<S::Error>>,
    ) -> Result<Event, IedError<S::Error>> {
        if self.acknowledged {
            if let Some(update) = self.monitor.take_snapshot() {
                return Ok(Event::Complete(update));
            }
            if self.monitor.recovery_needed() {
                if self.attempts >= self.maximum {
                    return Err(IedError::Invalid(if self.class == ReportClass::Buffered {
                        "BRCB snapshot recovery budget exhausted"
                    } else {
                        "URCB snapshot recovery budget exhausted"
                    }));
                }
                self.monitor.arm_snapshot();
                self.invoke_id = gi(client, self.deadline)?;
                self.attempts += 1;
                self.acknowledged = false;
            }
        }
        Ok(Event::Progress)
    }

    pub fn poll<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
        mut gi: impl FnMut(&mut IedClient<S>, u64) -> Result<u32, IedError<S::Error>>,
    ) -> Result<Event, IedError<S::Error>> {
        let context = context.with_deadline(self.deadline);
        (|| {
            context.checkpoint().map_err(MmsClientError::Stopped)?;
            if now >= self.deadline {
                return Err(IedError::Client(MmsClientError::Stopped(
                    OperationStop::DeadlineElapsed,
                )));
            }
            if self.acknowledged {
                let outcome = self.advance(client, &mut gi)?;
                if matches!(outcome, Event::Complete(_)) || !self.acknowledged {
                    return Ok(outcome);
                }
            }
            let event = client.poll(context, now)?;
            context.checkpoint().map_err(MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => Ok(Event::WouldBlock),
                MmsClientEvent::Progress => Ok(Event::Progress),
                MmsClientEvent::InformationReport(report) => {
                    if !self.monitor.ingest(&report) {
                        return Ok(Event::InformationReport(report));
                    }
                    self.advance(client, &mut gi)
                }
                MmsClientEvent::Write { invoke_id, results }
                    if !self.acknowledged && invoke_id == self.invoke_id =>
                {
                    match results.as_slice() {
                        [WriteResult::Success] => {}
                        [WriteResult::Failure(code)] => return Err(IedError::Access(*code)),
                        _ => return Err(IedError::Invalid("unexpected GI acknowledgement count")),
                    }
                    self.acknowledged = true;
                    self.advance(client, &mut gi)
                }
                MmsClientEvent::Negative { invoke_id, result }
                    if !self.acknowledged && invoke_id == self.invoke_id =>
                {
                    Err(IedError::Negative(result))
                }
                _ => Err(IedError::Invalid(if self.class == ReportClass::Buffered {
                    "unexpected BRCB snapshot response"
                } else {
                    "unexpected URCB snapshot response"
                })),
            }
        })()
    }
}
