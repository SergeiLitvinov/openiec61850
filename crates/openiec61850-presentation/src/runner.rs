//! Bounded Presentation composition with owned or explicit caller storage.
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::{
    PresentationEvent, PresentationPayload, PresentationRunner, PresentationRunnerError,
};
mod borrowed;
use crate::{DecodeLimits, PresentationData, PresentationError, decode_user_abort_borrowed};
pub use borrowed::{
    BorrowedPresentationEvent, BorrowedPresentationRunner, BorrowedPresentationRunnerError,
    PresentationBuffers,
};

/// Observable composed presentation phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresentationPhase {
    /// Lower transport/session negotiation is running.
    Session,
    /// Responder received CP and awaits an application-produced CPA.
    AwaitingResponse,
    /// Initiator awaits CPA.
    AwaitingAccept,
    /// User Abort committed; application data and normal release are forbidden.
    Aborted,
    /// Presentation context negotiation completed.
    Established,
}

fn decode_abort_payload(
    data: &[u8],
    limits: DecodeLimits,
) -> Result<Option<PresentationData<'_>>, PresentationError> {
    let decoded = decode_user_abort_borrowed(data, limits)?;
    Ok(if decoded.contexts.is_empty() {
        decoded.user_data
    } else {
        None
    })
}
