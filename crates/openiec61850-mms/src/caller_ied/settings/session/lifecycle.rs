//! Shared admission/readback/recovery state for exclusive original-association owners.
use super::{
    CallerSettingGroupPhase as P, CallerSettingGroupRecovery,
    CallerSettingGroupSessionError as Error, SettingGroupError, SettingGroupStatus, WriteResult,
};
use core::convert::Infallible;

/// One original-owner request; Select/Confirm/Release never imply activation or rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerSettingGroupStep {
    /// Startup or post-command SGCB readback.
    Status,
    /// Select the declared edit group after its initial range/selection check.
    Select,
    /// One explicit SG/SE value Read.
    Read,
    /// One explicit SG/SE root metadata query.
    Describe,
    /// One explicit SE Write consuming the fixed admission budget.
    Stage,
    /// Confirm staged values once; readback follows separately.
    Confirm,
    /// Explicit selection release; readback follows separately.
    Release,
}
/// Allocation-free SGCB lifecycle shared with the bound Rust edit session.
/// External owners retain exclusive association/reference/domain/schema/deadline provenance,
/// validate response shape, correlate and retire original IDs, and enforce engineering leases.
/// Preflight before queueing; admitted only after successful queueing. Submit definitive
/// responses after original retirement. Failure/cancellation does not undo peer changes.
pub struct CallerSettingGroupLifecycle {
    pub(super) recovery: CallerSettingGroupRecovery,
    max_writes: usize,
}
impl CallerSettingGroupLifecycle {
    /// Fix a nonzero edit group and positive admitted-write limit, without I/O or storage.
    /// # Errors
    /// Invalid edit group or zero write budget.
    pub fn new(group: u32, max_writes: usize) -> Result<Self, Error<Infallible>> {
        if max_writes == 0 {
            return Err(Error::State);
        }
        if group == 0 {
            return Err(Error::Profile(SettingGroupError::Range));
        }
        Ok(Self {
            max_writes,
            recovery: CallerSettingGroupRecovery {
                phase: P::Checking,
                pending: None,
                edit_group: group,
                status: None,
                writes_admitted: 0,
                selection_possible: false,
                staged_possible: false,
                confirmation_possible: false,
                confirmed: false,
            },
        })
    }
    /// Copy acknowledged state, owned invocation and conservative peer-effect history.
    pub const fn recovery(&self) -> CallerSettingGroupRecovery {
        self.recovery
    }
    /// Nonmutating request admission; queue refusal must leave all state/budgets unchanged.
    /// # Errors
    /// Pending original request, invalid phase or exhausted admitted SE-write budget.
    pub fn preflight<E>(&self, step: CallerSettingGroupStep) -> Result<(), Error<E>> {
        use CallerSettingGroupStep as S;
        if self.recovery.pending.is_some() {
            return Err(Error::State);
        }
        let phase = self.recovery.phase;
        let allowed = match step {
            S::Status => matches!(
                phase,
                P::Checking
                    | P::VerifyingSelection
                    | P::VerifyingConfirmation
                    | P::VerifyingRelease
            ),
            S::Select => phase == P::Selecting,
            S::Read | S::Describe | S::Stage | S::Confirm => phase == P::Editing,
            S::Release => matches!(phase, P::Editing | P::Confirmed),
        };
        if !allowed {
            return Err(Error::State);
        }
        if step == S::Stage && self.recovery.writes_admitted >= self.max_writes {
            return Err(Error::WriteLimit);
        }
        Ok(())
    }
    /// Commit one original queue admission. Refused admission consumes no ID/count/history.
    /// # Errors
    /// Same preflight state or budget refusal.
    pub fn admitted<E>(&mut self, step: CallerSettingGroupStep, id: u32) -> Result<(), Error<E>> {
        use CallerSettingGroupStep as S;
        self.preflight(step)?;
        self.recovery.pending = Some(id);
        match step {
            S::Status => {}
            S::Select => self.recovery.selection_possible = true,
            S::Read => self.recovery.phase = P::Reading,
            S::Describe => self.recovery.phase = P::Describing,
            S::Stage => {
                self.recovery.writes_admitted += 1;
                self.recovery.staged_possible = true;
                self.recovery.phase = P::Writing;
            }
            S::Confirm => {
                self.recovery.confirmation_possible = true;
                self.recovery.phase = P::Confirming;
            }
            S::Release => self.recovery.phase = P::Releasing,
        }
        Ok(())
    }
    fn correlated<E>(&self, id: u32) -> Result<(), Error<E>> {
        if self.recovery.pending != Some(id) {
            return Err(Error::Response);
        }
        Ok(())
    }
    /// Commit one validated, correlated SGCB readback after original response retirement.
    /// Selection observations do not prove current ownership/reservation or atomic peer state.
    /// Range/selection failures retain the definitive status and all possible-effect history.
    /// # Errors
    /// Wrong ID/phase, inconsistent scalar group range, changed range or unexpected selection.
    pub fn accept_status<E>(&mut self, id: u32, status: SettingGroupStatus) -> Result<P, Error<E>> {
        self.correlated(id)?;
        if !matches!(
            self.recovery.phase,
            P::Checking | P::VerifyingSelection | P::VerifyingConfirmation | P::VerifyingRelease
        ) {
            return Err(Error::State);
        }
        let old = self.recovery.status;
        self.recovery.pending = None;
        self.recovery.status = Some(status);
        let range = status.number_of_groups != 0
            && (1..=status.number_of_groups).contains(&status.active_group)
            && status.edit_group <= status.number_of_groups
            && self.recovery.edit_group <= status.number_of_groups
            && old.is_none_or(|old| old.number_of_groups == status.number_of_groups);
        if !range {
            self.fail();
            return Err(Error::Profile(SettingGroupError::Range));
        }
        let next = match self.recovery.phase {
            P::Checking if status.edit_group == 0 => P::Selecting,
            P::VerifyingSelection if status.edit_group == self.recovery.edit_group => P::Editing,
            P::VerifyingConfirmation if status.edit_group == self.recovery.edit_group => {
                P::Confirmed
            }
            P::VerifyingConfirmation | P::VerifyingRelease if status.edit_group == 0 => P::Complete,
            _ => {
                self.fail();
                return Err(Error::Selection);
            }
        };
        if next == P::Complete {
            self.recovery.selection_possible = false;
            self.recovery.staged_possible = false;
        }
        self.recovery.phase = next;
        Ok(next)
    }
    /// Commit one scalar Write result after shape validation and original response retirement.
    /// Confirm ACK clears staged uncertainty, but release still requires readback; no activation.
    /// # Errors
    /// Wrong ID/phase or original access refusal (retained verbatim).
    pub fn accept_write<E>(&mut self, id: u32, result: WriteResult) -> Result<P, Error<E>> {
        self.correlated(id)?;
        if !matches!(
            self.recovery.phase,
            P::Selecting | P::Writing | P::Confirming | P::Releasing
        ) {
            return Err(Error::State);
        }
        self.recovery.pending = None;
        if let WriteResult::Failure(code) = result {
            self.fail();
            return Err(Error::Denied(code));
        }
        let next = match self.recovery.phase {
            P::Selecting => P::VerifyingSelection,
            P::Writing => P::Editing,
            P::Confirming => {
                self.recovery.confirmed = true;
                self.recovery.confirmation_possible = false;
                self.recovery.staged_possible = false;
                P::VerifyingConfirmation
            }
            P::Releasing => P::VerifyingRelease,
            _ => return Err(Error::State),
        };
        self.recovery.phase = next;
        Ok(next)
    }
    /// Return to Editing after exact original SG/SE value or metadata validation/retirement.
    /// # Errors
    /// Wrong ID or non-value lifecycle phase.
    pub fn accept_value<E>(&mut self, id: u32) -> Result<P, Error<E>> {
        self.correlated(id)?;
        if !matches!(self.recovery.phase, P::Reading | P::Describing) {
            return Err(Error::State);
        }
        self.recovery.pending = None;
        self.recovery.phase = P::Editing;
        Ok(P::Editing)
    }
    /// Definitive negative response after retirement, preserving admitted mutation history.
    /// # Errors
    /// Original ID mismatch; unrelated negatives leave this lifecycle unchanged.
    pub fn negative<E>(&mut self, id: u32) -> Result<(), Error<E>> {
        self.correlated(id)?;
        self.recovery.pending = None;
        self.fail();
        Ok(())
    }
    /// Stop unfinished work without guessing pending retirement, rollback or selection release.
    pub fn fail(&mut self) {
        if self.recovery.phase != P::Complete {
            self.recovery.phase = P::Failed;
        }
    }
    /// Record explicit owner cancellation/retirement of this exact ID; unrelated IDs have no effect.
    pub fn retired(&mut self, id: u32) {
        if self.recovery.pending == Some(id) {
            self.recovery.pending = None;
        }
    }
}
