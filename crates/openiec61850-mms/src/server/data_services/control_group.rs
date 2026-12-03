//! Original model/service-owner composition for multiple caller-owned controls.
use super::{BorrowedServerRequest, CallerMmsLocalDataServices};
use crate::{
    journal::CallerJournalStore,
    server::{
        CallerMmsJournalRecord, CallerMmsReportEventTarget, CallerMmsRoutedLogGroup,
        control_service::{
            CallerControlGroupHandler, CallerMmsControlGroup, ControlCompletion, ControlDispatch,
            ControlGroupErrorPolicy, ControlGroupPoll, ControlGroupWorkspace, ControlServiceError,
            ControlServicePolicy,
        },
    },
    variable_access::ObjectName,
};
impl<P: crate::server::control_service::ControlGroupAttributesPolicy>
    CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Disclose a CO container schema through original model/association and parent/leaf policies.
    /// None delegates to existing protected metadata discovery; no parent value is synthesized.
    /// # Errors
    /// Original subtree/schema, complete type/response quota or disclosure permission fails.
    pub fn handle_control_attributes(
        &mut self,
        group: &CallerMmsControlGroup<'_, '_, '_>,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        let crate::runner::BorrowedMmsRequest::GetVariableAccessAttributes { name, limits } =
            request.value
        else {
            return Ok(None);
        };
        group.encode_control_attributes(
            self.model,
            crate::server::CallerMmsVariableAttributesRequest {
                invoke_id: request.invoke_id,
                name,
                association: self.association,
            },
            crate::server::CallerMmsVariableAttributesLimits {
                types: limits,
                max_response_bytes: self.limits.read.max_response_bytes,
            },
            self.policy,
            output,
        )
    }
}
impl<P> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P> {
    /// Inspect a bounded number of original control timers, attempting at most one due command.
    /// Uses the retained original model and command association/generation, even when the
    /// configured schedule survives disconnect. This trusted device work is not peer authority.
    /// Inspect the returned original association before physical completion; do not adopt the
    /// command into the currently served connection. Cursor advances after refusal or failure.
    pub fn poll_control_group<H: CallerControlGroupHandler<Error = u16>>(
        &self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        now: u64,
        budget: usize,
        handler: &mut H,
    ) -> Option<ControlGroupPoll> {
        group.poll_next(self.model, now, budget, handler)
    }
    /// Route pure CO batches through original service model/candidate buffers and response cap.
    /// Ordinary requests return None for existing protected/discovery dispatch. Each Write
    /// member has its own admission/outcome; successful earlier commands are not rolled back.
    /// # Errors
    /// Original association, group/profile, workspace or complete response admission fails.
    pub fn handle_control_group<
        'name,
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, 'name, '_>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, C, H>,
        workspace: &mut ControlGroupWorkspace<'_, 'name>,
        errors: &mut impl ControlGroupErrorPolicy,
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
        group.handle(
            self.model,
            request.invoke_id,
            request.value,
            &mut bound,
            workspace,
            errors,
            &mut output[..capacity],
        )
    }
    /// Complete exact original Oper using retained service model and feedback staging buffers.
    /// # Errors
    /// Unknown Oper, wrong original association or endpoint/model/output admission fails.
    pub fn complete_control_group(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
    ) -> Result<(), ControlServiceError> {
        if completion.association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        self.complete_device_control_group(group, oper, completion)
    }
    /// Complete trusted device work using its original command owner, independently of the
    /// connection currently served by this model owner. This is not a peer service entry point.
    /// The exact original endpoint, association generation and ctlNum remain mandatory. Work
    /// retained after disconnect commits physical feedback without output to the dead owner.
    /// # Errors
    /// Original model/control/owner/number, feedback or output admission fails.
    pub fn complete_device_control_group(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
    ) -> Result<(), ControlServiceError> {
        group.complete(self.model, oper, completion, self.buffers.write_scratch)
    }
    /// Complete exact original Oper atomically with retained model, original RCBs and history.
    /// # Errors
    /// Unknown Oper, wrong association or any endpoint/model/event/history admission fails.
    pub fn complete_control_group_events(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        oper: ObjectName<'_>,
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
        self.complete_device_control_group_events(group, oper, completion, now, targets, journal)
    }
    /// Complete trusted original device work atomically with physical feedback, RCBs and
    /// optional history. A different currently served connection does not adopt the command;
    /// the endpoint still validates its original association generation and control number.
    /// # Errors
    /// Original binding/owner or any feedback/event/history reservation fails.
    pub fn complete_device_control_group_events(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(), ControlServiceError> {
        group.complete_events(
            self.model,
            oper,
            completion,
            self.buffers.write_scratch,
            now,
            targets,
            journal,
        )
    }
    /// Complete exact original Oper atomically with original RCBs and routed LCB/journal owners.
    /// # Errors
    /// Unknown Oper, wrong association or any endpoint/model/route/publication admission fails.
    pub fn complete_control_group_routed_logs(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        if completion.association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        self.complete_device_control_group_routed_logs(group, oper, completion, now, targets, logs)
    }
    /// Complete trusted original device work with the original RCB and routed LCB/journal
    /// transaction, independently of the currently served connection. All original endpoint
    /// ownership and publication reservations remain required; no old report is readdressed.
    /// # Errors
    /// Original binding/owner or any feedback/event/route/producer/journal admission fails.
    pub fn complete_device_control_group_routed_logs(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        group.complete_routed_logs(
            self.model,
            oper,
            completion,
            self.buffers.write_scratch,
            now,
            targets,
            logs,
        )
    }
}
