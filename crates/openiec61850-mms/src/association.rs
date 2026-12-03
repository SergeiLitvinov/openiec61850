//! Runtime-independent MMS client association lifecycle.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

use crate::confirmed::ConfirmedError;
use crate::{MmsError, MmsSliceError};
use core::{error::Error, fmt};
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::ClientAssociation;
mod borrowed;
pub use borrowed::BorrowedClientAssociation;

/// Observable client-association state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AssociationState {
    /// No MMS association is active.
    #[default]
    Idle,
    /// An Initiate Request was sent and a response is pending.
    AwaitingInitiateResponse,
    /// Initiate negotiation completed successfully.
    Associated,
    /// Conclude is pending; negotiated request capacity is retained but service is suspended.
    Concluding,
}

impl fmt::Display for AssociationState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => formatter.write_str("idle"),
            Self::AwaitingInitiateResponse => formatter.write_str("awaiting initiate response"),
            Self::Associated => formatter.write_str("associated"),
            Self::Concluding => formatter.write_str("concluding"),
        }
    }
}

/// MMS association lifecycle or request-tracking error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssociationError {
    /// An operation is invalid in the current state.
    InvalidState {
        /// Required state.
        expected: AssociationState,
        /// Current state.
        actual: AssociationState,
    },
    /// The Initiate Response did not arrive before the supplied deadline.
    InitiateDeadlineElapsed,
    /// Initiate PDU encoding or decoding failed.
    Mms(MmsError),
    /// Conclude cannot start while confirmed requests remain outstanding.
    OutstandingRequests(usize),
    /// Confirmed-request tracking failed.
    Confirmed(ConfirmedError),
}

impl fmt::Display for AssociationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState { expected, actual } => {
                write!(
                    formatter,
                    "MMS association is {actual}, expected {expected}"
                )
            }
            Self::InitiateDeadlineElapsed => formatter.write_str("MMS initiate deadline elapsed"),
            Self::Mms(error) => error.fmt(formatter),
            Self::Confirmed(error) => error.fmt(formatter),
            Self::OutstandingRequests(count) => {
                write!(formatter, "MMS Conclude has {count} outstanding requests")
            }
        }
    }
}

impl Error for AssociationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Mms(error) => Some(error),
            Self::Confirmed(error) => Some(error),
            _ => None,
        }
    }
}

impl From<MmsError> for AssociationError {
    fn from(error: MmsError) -> Self {
        Self::Mms(error)
    }
}

impl From<ConfirmedError> for AssociationError {
    fn from(error: ConfirmedError) -> Self {
        Self::Confirmed(error)
    }
}

impl From<MmsSliceError> for AssociationError {
    fn from(error: MmsSliceError) -> Self {
        Self::Mms(error.into())
    }
}
fn require_state(
    actual: AssociationState,
    expected: AssociationState,
) -> Result<(), AssociationError> {
    if actual == expected {
        Ok(())
    } else {
        Err(AssociationError::InvalidState { expected, actual })
    }
}
fn deadline_elapsed(deadline: Option<u64>, now: u64) -> bool {
    deadline.is_some_and(|deadline| now >= deadline)
}
