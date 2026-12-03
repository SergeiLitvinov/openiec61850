//! Route application-confirmed completion to the exact original Oper without exposing table mutation.
use super::super::{CallerMmsWriteBuffer, ControlCompletion};
use super::{CallerMmsControlGroup, CallerMmsModel, ControlServiceError, ObjectName};
use crate::{
    journal::CallerJournalStore,
    server::{CallerMmsJournalRecord, CallerMmsReportEventTarget, CallerMmsRoutedLogGroup},
};
impl CallerMmsControlGroup<'_, '_, '_> {
    /// Complete the exact original Oper with explicitly supplied physical feedback.
    /// # Errors
    /// Unknown Oper or original endpoint owner/state/schema/output/feedback admission failure.
    pub fn complete(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), ControlServiceError> {
        self.oper(oper)?.complete(
            model,
            completion.association,
            completion.number,
            completion.termination,
            completion.variables,
            completion.values,
            candidates,
        )
    }
    /// Complete the original Oper atomically with original RCBs and optional history.
    /// # Errors
    /// Unknown Oper or any original endpoint/model/event/history admission refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Exact control, physical feedback and explicit publication owners"
    )]
    pub fn complete_events(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(), ControlServiceError> {
        self.oper(oper)?
            .complete_events(model, completion, candidates, now, targets, journal)
    }
    /// Complete the original Oper atomically with original RCBs and routed LCB/journal owners.
    /// # Errors
    /// Unknown Oper or any original endpoint/model/route/event/history admission refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Exact control, physical feedback and explicit publication owners"
    )]
    pub fn complete_routed_logs(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        oper: ObjectName<'_>,
        completion: ControlCompletion<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        group: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        self.oper(oper)?
            .complete_routed_logs(model, completion, candidates, now, targets, group)
    }
}
