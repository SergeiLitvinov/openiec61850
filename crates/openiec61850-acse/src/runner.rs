//! Composed ACSE polling over owned or caller-provided protocol storage.
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::{AcseEvent, AcseRunner, AcseRunnerError, OwnedExternal};
mod borrowed;
pub use borrowed::{AcseBuffers, BorrowedAcseEvent, BorrowedAcseRunner, BorrowedAcseRunnerError};
/// Observable composed association phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcsePhase {
    /// Lower presentation negotiation is in progress.
    Presentation,
    /// Responder received AARQ and awaits an application decision.
    AwaitingResponse,
    /// Association is established.
    Associated,
    /// Association was rejected.
    Rejected,
    /// A release request was sent or received and awaits RLRE.
    Releasing,
    /// Association was released normally.
    Closed,
    /// Association was aborted.
    Aborted,
}

/// Internal dispatch shared by core/owned to keep provisional carrier semantics identical.
#[derive(Clone, Copy)]
pub(super) enum DataDisposition {
    Data,
    Lifecycle,
    Unexpected,
}
pub(super) fn data_disposition(
    phase: AcsePhase,
    acse_context: i64,
    data_context: i64,
    received: i64,
    first: Option<&u8>,
    mms: bool,
) -> DataDisposition {
    if received == acse_context && matches!(first, Some(0x62..=0x64)) {
        if mms {
            DataDisposition::Unexpected
        } else {
            DataDisposition::Lifecycle
        }
    } else if received == data_context {
        if phase == AcsePhase::Associated {
            DataDisposition::Data
        } else {
            DataDisposition::Unexpected
        }
    } else if received == acse_context {
        DataDisposition::Lifecycle
    } else {
        DataDisposition::Unexpected
    }
}
