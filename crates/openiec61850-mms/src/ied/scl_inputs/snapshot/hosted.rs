//! Explicit sleeping adapter over the shared caller-polled observation.
use super::{
    IedError, InputProjectionLimits, InputValueProjection, SclInputProjectionEvent,
    SclInputProjectionSnapshot, SclReportInputs,
};
use crate::ied::blocking::BlockingIedClient;
use openiec61850_platform::{ByteStream, OperationContext};
impl SclReportInputs {
    /// Observe checked live column types, without claiming current RCB.DatSet/RptID binding.
    /// # Errors
    /// Shared polling source/schema/resource/transport/stop or missing report handler failures.
    pub fn value_projection<S: ByteStream>(
        &self,
        client: &mut BlockingIedClient<'_, S>,
        limits: InputProjectionLimits,
        context: OperationContext<'_>,
    ) -> Result<InputValueProjection, IedError<S::Error>> {
        let operation =
            self.begin_value_projection(client.client, limits, context.deadline_ms())?;
        run(operation, client, context)
    }
    /// Observe actual RCB.DatSet/RptID before and after schema queries on the original client.
    /// Uses the shared polling operation and original deadline; no writes/reconnect or remote lock.
    /// # Errors
    /// Invalid expected identity, binding/source/schema, resource, report handler, transport/stop.
    pub fn report_binding_projection<S: ByteStream>(
        &self,
        client: &mut BlockingIedClient<'_, S>,
        report_id: &str,
        limits: InputProjectionLimits,
        context: OperationContext<'_>,
    ) -> Result<InputValueProjection, IedError<S::Error>> {
        let operation = self.begin_report_binding_projection(
            client.client,
            report_id,
            limits,
            context.deadline_ms(),
        )?;
        run(operation, client, context)
    }
}
fn run<S: ByteStream>(
    mut operation: SclInputProjectionSnapshot<S::Error>,
    client: &mut BlockingIedClient<'_, S>,
    context: OperationContext<'_>,
) -> Result<InputValueProjection, IedError<S::Error>> {
    loop {
        match operation.poll(client.client, context, context.now_ms())? {
            SclInputProjectionEvent::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            SclInputProjectionEvent::Progress => {}
            SclInputProjectionEvent::InformationReport(report) => {
                if let Some(handler) = &mut client.reports {
                    handler(report);
                } else {
                    let _ = operation.abandon(client.client);
                    return Err(IedError::Invalid("SCL projection report handler required"));
                }
            }
            SclInputProjectionEvent::Complete(projection) => return Ok(projection),
        }
    }
}
