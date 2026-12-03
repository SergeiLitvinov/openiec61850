//! Runtime-independent ACSE state machines with owned or caller-provided storage.
//! Standard baseline: ITU-T X.227 (04/1995), Amendments 1-2 (1996-1997).
//! Verification: OPEN-NORMATIVE.
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::{AssociationError, Initiator, Responder};
mod borrowed;
use crate::{AssociateResult, ReleaseResponseReason};
pub use borrowed::{BorrowedAssociationError, BorrowedInitiator, BorrowedResponder};
use openiec61850_ber::ObjectIdentifierRef;
/// Observable ACSE association state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AssociationState {
    /// No association attempt is active.
    #[default]
    Idle,
    /// AARQ was sent or received and AARE is pending.
    AwaitingAssociateResponse,
    /// The association is established.
    Associated,
    /// RLRQ was sent or received and RLRE is pending.
    AwaitingReleaseResponse,
    /// Association was rejected or normally released.
    Closed,
    /// Association was aborted.
    Aborted,
}

#[derive(Clone, Copy)]
pub(super) enum Violation {
    InvalidState {
        expected: AssociationState,
        actual: AssociationState,
    },
    MissingContext,
    ContextMismatch,
}
pub(super) fn require_state(
    expected: AssociationState,
    actual: AssociationState,
) -> Result<(), Violation> {
    if actual == expected {
        Ok(())
    } else {
        Err(Violation::InvalidState { expected, actual })
    }
}
pub(super) fn abortable(state: AssociationState) -> Result<(), Violation> {
    if matches!(
        state,
        AssociationState::AwaitingAssociateResponse
            | AssociationState::Associated
            | AssociationState::AwaitingReleaseResponse
    ) {
        Ok(())
    } else {
        require_state(AssociationState::Associated, state)
    }
}
pub(super) fn validate_context(
    requested: Option<ObjectIdentifierRef<'_>>,
    received: ObjectIdentifierRef<'_>,
) -> Result<(), Violation> {
    let requested = requested.ok_or(Violation::MissingContext)?;
    if requested == received {
        Ok(())
    } else {
        Err(Violation::ContextMismatch)
    }
}
pub(super) const fn associate_state(result: AssociateResult) -> AssociationState {
    if matches!(result, AssociateResult::Accepted) {
        AssociationState::Associated
    } else {
        AssociationState::Closed
    }
}
pub(super) fn release_state(reason: Option<ReleaseResponseReason>) -> AssociationState {
    if reason == Some(ReleaseResponseReason::NotFinished) {
        AssociationState::Associated
    } else {
        AssociationState::Closed
    }
}
