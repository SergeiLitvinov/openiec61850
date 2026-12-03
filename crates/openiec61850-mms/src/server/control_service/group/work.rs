//! Bounded fair timers and original-association output admission.
use super::{
    CallerControlGroupHandler, CallerMmsControlGroup, CallerMmsModel, CallerMmsReportAssociation,
    ControlGroupInformation, ControlGroupInformationToken, ControlGroupPoll, ControlServiceError,
};
use crate::runner::{BorrowedMmsRunner, BorrowedMmsRunnerError};
impl CallerMmsControlGroup<'_, '_, '_> {
    /// Earliest selection expiry or scheduled activation. After acknowledgment
    /// frees an output slot, a deferred failure requests an immediate poll.
    pub fn wake_at(&self) -> Option<u64> {
        self.controls
            .iter()
            .filter_map(super::CallerMmsControlService::wake_at)
            .min()
    }
    /// Inspect at most budget original controls, starting after the last inspected control.
    /// Attempt one due timer or deferred output using its retained original
    /// association; advance even on refusal.
    /// This is trusted device polling, not a remote peer operation. Retained disconnected
    /// scheduled commands keep the original generation. Zero budget performs no work.
    pub fn poll_next<H: CallerControlGroupHandler<Error = u16>>(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        now: u64,
        budget: usize,
        handler: &mut H,
    ) -> Option<ControlGroupPoll> {
        let count = self.controls.len();
        for _ in 0..budget.min(count) {
            let index = self.poll_cursor;
            self.poll_cursor = (index + 1) % count;
            let control = &mut self.controls[index];
            if control.wake_at().is_some_and(|due| now >= due) {
                let association = control.owner?;
                let target = control.binding.oper;
                let mut actuator = |op: super::CallerControlOperation<'_>| {
                    handler.operate_associated(association, target, op)
                };
                return Some(ControlGroupPoll {
                    index,
                    association,
                    result: control.poll(model, association, now, &mut actuator),
                });
            }
        }
        None
    }
    fn next_information_index(
        &mut self,
        association: CallerMmsReportAssociation,
        budget: usize,
    ) -> Option<usize> {
        let count = self.controls.len();
        for _ in 0..budget.min(count) {
            let index = self.information_cursor;
            self.information_cursor = (index + 1) % count;
            if self.controls[index].information(association).is_some() {
                return Some(index);
            }
        }
        None
    }
    /// Inspect at most budget controls for original-association output. Cursor advances on a
    /// returned view even without acknowledgment, so one unacknowledged control cannot starve
    /// others. A token includes table and endpoint identity as well as original generation.
    pub fn information_next(
        &mut self,
        association: CallerMmsReportAssociation,
        budget: usize,
    ) -> Option<ControlGroupInformation<'_>> {
        let index = self.next_information_index(association, budget)?;
        let table = self.table();
        let view = self.controls[index].information(association)?;
        Some(ControlGroupInformation {
            index,
            token: ControlGroupInformationToken {
                table,
                index,
                inner: view.token,
            },
            encoded: view.encoded,
        })
    }
    /// Release only the exact original group/endpoint output after successful local admission.
    /// Wrong-group and stale tokens cannot clear a different command with the same ctlNum.
    /// # Errors
    /// Token/table/index/original-association output no longer matches.
    pub fn acknowledge_information(
        &mut self,
        token: ControlGroupInformationToken,
    ) -> Result<(), ControlServiceError> {
        if token.table != self.table() {
            return Err(ControlServiceError::GroupConfiguration);
        }
        self.controls
            .get_mut(token.index)
            .ok_or(ControlServiceError::UnknownControl)?
            .acknowledge_information(token.inner)
    }
    /// Admit one original-association report through its explicitly bound MMS runner. Failed
    /// admission preserves the endpoint's report and advances the cursor for fair retry. The
    /// application authenticates the runner/generation pairing. No remote receipt is inferred.
    /// # Errors
    /// Original runner validation, negotiated quota or lower queue admission fails.
    pub fn queue_information_next<E>(
        &mut self,
        association: CallerMmsReportAssociation,
        budget: usize,
        runner: &mut BorrowedMmsRunner<'_, '_>,
    ) -> Result<Option<usize>, BorrowedMmsRunnerError<E>> {
        let Some(index) = self.next_information_index(association, budget) else {
            return Ok(None);
        };
        self.controls[index].queue_information(association, runner)?;
        Ok(Some(index))
    }
    /// Apply original-generation disconnect policy to every original endpoint.
    pub fn disconnect(&mut self, association: CallerMmsReportAssociation) {
        for control in &mut *self.controls {
            control.disconnect(association);
        }
    }
}
