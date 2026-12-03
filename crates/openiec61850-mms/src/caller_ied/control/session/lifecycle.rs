//! Shared admission and conservative recovery for original-association control commands.
use super::{
    CallerControlError, CallerControlNumbers, CallerControlPhase as P, CallerControlRecovery,
    CallerControlSessionError as Error, CommandTermination, ControlModel,
};

/// Explicit outgoing control step. Deadlines/schema/transport checks remain with the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerControlStep {
    /// Model-specific SBO/SBOw selection.
    Select,
    /// Operate with the same immutable command and reserved number.
    Operate,
    /// Explicit Cancel, only after an acknowledged selection or pending outcome.
    Cancel,
}
/// Allocation-free lifecycle shared by bound Rust sessions and caller-storage adapters.
/// Admission occurs only after the original request has been queued. This kernel neither
/// encodes commands nor authenticates schemas/tokens/terminations, polls or cancels transport.
/// Keep one immutable command/profile and one association number sequence with this lifecycle.
#[derive(Clone, Copy, Debug)]
pub struct CallerControlLifecycle {
    pub(super) model: ControlModel,
    pub(super) number: u8,
    pub(super) recovery: CallerControlRecovery,
    scheduled: bool,
}
impl CallerControlLifecycle {
    /// Inspect the next number without reserving it; no admission changes the sequence.
    /// # Errors
    /// Exhausted association sequence.
    pub fn new(
        model: ControlModel,
        scheduled: bool,
        numbers: &CallerControlNumbers,
    ) -> Result<Self, Error<core::convert::Infallible>> {
        let number = numbers.next().ok_or(Error::NumberExhausted)?;
        Ok(Self {
            model,
            number,
            scheduled,
            recovery: CallerControlRecovery {
                phase: P::Idle,
                pending: None,
                command_number: None,
                selection_possible: false,
                outcome_possible: false,
                termination: None,
            },
        })
    }
    /// Copied original-ID ownership and admitted command uncertainty.
    pub const fn recovery(self) -> CallerControlRecovery {
        self.recovery
    }
    /// Candidate/reserved ctlNum for the immutable payload; not itself a reservation.
    pub const fn number(self) -> u8 {
        self.number
    }
    /// Nonmutating phase/model/pending and sequence admission.
    /// Recheck immediately before queueing under exclusive association ownership.
    /// # Errors
    /// Wrong phase/pending ID or another lifecycle consumed this candidate number.
    pub fn preflight<E>(
        &self,
        step: CallerControlStep,
        numbers: &CallerControlNumbers,
    ) -> Result<(), Error<E>> {
        if self.recovery.pending.is_some()
            || (self.recovery.command_number.is_none() && numbers.next() != Some(self.number))
        {
            return Err(Error::State);
        }
        let valid = match step {
            CallerControlStep::Select => self.model.sbo() && self.recovery.phase == P::Idle,
            CallerControlStep::Operate => {
                self.recovery.phase
                    == if self.model.sbo() {
                        P::Selected
                    } else {
                        P::Idle
                    }
            }
            CallerControlStep::Cancel => matches!(
                self.recovery.phase,
                P::Selected | P::AwaitTermination | P::Scheduled
            ),
        };
        if valid { Ok(()) } else { Err(Error::State) }
    }
    /// Commit an already admitted original request and claim ctlNum once, never wrap/refund.
    /// # Errors
    /// Failed preflight; sequence/recovery remain untouched.
    pub fn admitted<E>(
        &mut self,
        step: CallerControlStep,
        id: u32,
        numbers: &mut CallerControlNumbers,
    ) -> Result<(), Error<E>> {
        self.preflight(step, numbers)?;
        if self.recovery.command_number.is_none() {
            numbers.next += 1;
            self.recovery.command_number = Some(self.number);
        }
        match step {
            CallerControlStep::Select => {
                self.recovery.phase = P::Selecting;
                self.recovery.selection_possible = true;
            }
            CallerControlStep::Operate => {
                self.recovery.phase = P::Operating;
                self.recovery.outcome_possible = true;
            }
            CallerControlStep::Cancel => self.recovery.phase = P::Canceling,
        }
        self.recovery.pending = Some(id);
        Ok(())
    }
    fn expected<E>(&self, id: u32) -> Result<(), Error<E>> {
        if self.recovery.pending != Some(id)
            || !matches!(
                self.recovery.phase,
                P::Selecting | P::Operating | P::Canceling
            )
        {
            return Err(Error::State);
        }
        Ok(())
    }
    /// Commit an exact positive scalar Write ACK or validated normal SBO token.
    /// Early enhanced termination never substitutes for this original acknowledgement.
    /// # Errors
    /// Wrong original ID/phase; unchanged recovery.
    pub fn accept_success<E>(&mut self, id: u32) -> Result<P, Error<E>> {
        self.expected(id)?;
        self.recovery.pending = None;
        self.recovery.phase = match self.recovery.phase {
            P::Selecting => P::Selected,
            P::Operating if self.model.enhanced() => {
                self.recovery.selection_possible = false;
                if self.recovery.termination.is_some() {
                    self.recovery.outcome_possible = false;
                    P::Complete
                } else {
                    P::AwaitTermination
                }
            }
            P::Operating => {
                self.recovery.selection_possible = false;
                if self.scheduled {
                    P::Scheduled
                } else {
                    self.recovery.outcome_possible = false;
                    P::Complete
                }
            }
            P::Canceling => {
                self.recovery.selection_possible = false;
                self.recovery.outcome_possible = false;
                P::Cancelled
            }
            _ => unreachable!("expected validates acknowledgement phase"),
        };
        Ok(self.recovery.phase)
    }
    /// Commit a definitive original negative/access denial; retain possible remote effects.
    /// # Errors
    /// Wrong original ID/phase, without mutation.
    pub fn negative<E>(&mut self, id: u32) -> Result<(), Error<E>> {
        if self.recovery.pending != Some(id)
            || !matches!(
                self.recovery.phase,
                P::Selecting | P::Operating | P::Canceling | P::Failed
            )
        {
            return Err(Error::State);
        }
        self.recovery.pending = None;
        self.recovery.phase = P::Failed;
        Ok(())
    }
    /// Record an already schema/object/origin/number-correlated enhanced termination.
    /// Conflicting results fail while retaining the original pending ACK and first result.
    /// # Errors
    /// Wrong phase/model or conflicting result.
    pub fn termination<E>(&mut self, result: CommandTermination) -> Result<(), Error<E>> {
        if !self.model.enhanced()
            || !matches!(self.recovery.phase, P::Operating | P::AwaitTermination)
        {
            return Err(Error::State);
        }
        if self.recovery.termination.is_some_and(|old| old != result) {
            self.fail();
            return Err(Error::Profile(CallerControlError::TerminationConflict));
        }
        self.recovery.termination = Some(result);
        if self.recovery.phase == P::AwaitTermination {
            self.recovery.phase = P::Complete;
            self.recovery.outcome_possible = false;
        }
        Ok(())
    }
    /// Explicit acknowledgement of independently reconciled normal scheduled outcome.
    /// # Errors
    /// Not a normal scheduled outcome; never clears enhanced termination uncertainty.
    pub fn acknowledge_scheduled_outcome<E>(&mut self) -> Result<(), Error<E>> {
        if self.recovery.phase != P::Scheduled || self.model.enhanced() {
            return Err(Error::State);
        }
        self.recovery.outcome_possible = false;
        self.recovery.phase = P::Complete;
        Ok(())
    }
    /// Fail locally without wire I/O/rollback or retiring any original ID.
    pub fn fail(&mut self) {
        if !matches!(self.recovery.phase, P::Complete | P::Cancelled) {
            self.recovery.phase = P::Failed;
        }
    }
    /// Retire only the exact owned ID after the original runner has retired/cancelled it.
    pub fn retired(&mut self, id: u32) {
        if self.recovery.pending == Some(id) {
            self.recovery.pending = None;
        }
    }
}
