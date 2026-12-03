//! CO admission through the original local service owner and original candidate workspace.
use super::{BorrowedServerRequest, CallerMmsLocalDataServices};
use crate::data::BorrowedDataValues;
use crate::journal::CallerJournalStore;
use crate::server::control::CallerControlHandler;
use crate::server::control_service::{
    CallerMmsControlService, ControlCompletion, ControlDispatch, ControlServiceError,
    ControlServicePolicy,
};
use crate::server::{
    CallerMmsJournalRecord, CallerMmsReportAssociation, CallerMmsReportEventTarget,
    CallerMmsRoutedLogGroup, control::CommandTermination, control::ControlOutcome,
};
use crate::variable_access::BorrowedVariables;
impl<P> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P> {
    /// Route a bound CO request using the same original model and trusted association as ordinary
    /// services. None delegates to the existing protected/discovery handler. The dispatch's
    /// value buffer and policy remain explicit; service reply capacity is enforced here too.
    /// # Errors
    /// Wrong association, schema, ownership, authorization, capacity or lifecycle refusal.
    pub fn handle_control_service<C: ControlServicePolicy, H: CallerControlHandler<Error = u16>>(
        &mut self,
        control: &mut CallerMmsControlService<'_, '_>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, C, H>,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        if dispatch.association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let mut bound = ControlDispatch {
            association: dispatch.association,
            now: dispatch.now,
            max_response_bytes: dispatch.max_response_bytes,
            policy: &mut *dispatch.policy,
            handler: &mut *dispatch.handler,
            value: &mut *dispatch.value,
            candidates: self.buffers.write_scratch,
        };
        control.handle(
            self.model,
            request.invoke_id,
            request.value,
            &mut bound,
            &mut output[..capacity],
        )
    }
    /// Complete an enhanced command using the original model and retained service workspace.
    /// Feedback is explicit; no control value is silently copied into status attributes.
    /// # Errors
    /// Wrong association/state, pending output, feedback/schema or capacity refusal.
    pub fn complete_control_service(
        &mut self,
        control: &mut CallerMmsControlService<'_, '_>,
        association: CallerMmsReportAssociation,
        number: u8,
        termination: CommandTermination,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
    ) -> Result<(), ControlServiceError> {
        if association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        control.complete(
            self.model,
            association,
            number,
            termination,
            variables,
            values,
            self.buffers.write_scratch,
        )
    }
    /// Poll shared CO timers against the original retained model.
    /// # Errors
    /// Wrong association/model, output backpressure, capacity or actuator refusal.
    pub fn poll_control_service<H: CallerControlHandler<Error = u16>>(
        &self,
        control: &mut CallerMmsControlService<'_, '_>,
        association: CallerMmsReportAssociation,
        now: u64,
        handler: &mut H,
    ) -> Result<Option<ControlOutcome>, ControlServiceError> {
        if association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        control.poll(self.model, association, now, handler)
    }
    /// Complete enhanced CO together with the original feedback, RCB windows and optional history.
    /// Uses retained service candidate workspace; no shadow model or transport I/O is introduced.
    /// # Errors
    /// Wrong original association or any control/model/report/history admission refusal.
    pub fn complete_control_events(
        &mut self,
        control: &mut CallerMmsControlService<'_, '_>,
        completion: ControlCompletion<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(), ControlServiceError> {
        if completion.association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        control.complete_events(
            self.model,
            completion,
            self.buffers.write_scratch,
            now,
            targets,
            journal,
        )
    }
    /// Complete enhanced CO atomically with original RCB and routed LCB/journal owners.
    /// # Errors
    /// Wrong original association or any control/model/route/event/history admission refusal.
    pub fn complete_control_routed_logs(
        &mut self,
        control: &mut CallerMmsControlService<'_, '_>,
        completion: ControlCompletion<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        group: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        if completion.association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        control.complete_routed_logs(
            self.model,
            completion,
            self.buffers.write_scratch,
            now,
            targets,
            group,
        )
    }
}
