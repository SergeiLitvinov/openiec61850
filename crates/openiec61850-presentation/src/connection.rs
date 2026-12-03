//! Presentation negotiation with owned or caller-provided context storage.
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::{ConnectionError, Initiator, Responder};
mod borrowed;
use crate::{BorrowedContextResults, BorrowedContexts, ContextResultKind};
pub use borrowed::{BorrowedConnectionError, BorrowedInitiator, BorrowedResponder};
use openiec61850_ber::ObjectIdentifierRef;

/// Observable state of a presentation connection negotiation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConnectionState {
    /// No connection PDU has been processed.
    #[default]
    Idle,
    /// A CP was sent or received and a CPA is expected.
    AwaitingAccept,
    /// Context negotiation completed successfully.
    Established,
    /// The connection was terminated by a presentation abort.
    Aborted,
}

pub(super) enum AcceptViolation<'a> {
    Count {
        proposed: usize,
        received: usize,
    },
    Syntax {
        identifier: i64,
        syntax: ObjectIdentifierRef<'a>,
    },
    UserData(i64),
}
pub(super) fn validate_accept_views<'a>(
    proposed: BorrowedContexts<'_>,
    results: BorrowedContextResults<'a>,
    user_data_context: Option<i64>,
) -> Result<(), AcceptViolation<'a>> {
    if proposed.len() != results.len() {
        return Err(AcceptViolation::Count {
            proposed: proposed.len(),
            received: results.len(),
        });
    }
    for (context, result) in proposed.iter().zip(results.iter()) {
        if let Some(syntax) = result.transfer_syntax.filter(|syntax| {
            !context
                .transfer_syntaxes
                .iter()
                .any(|offered| offered == *syntax)
        }) {
            return Err(AcceptViolation::Syntax {
                identifier: context.identifier,
                syntax,
            });
        }
    }
    if let Some(identifier) = user_data_context.filter(|identifier| {
        !proposed
            .iter()
            .zip(results.iter())
            .any(|(context, result)| {
                context.identifier == *identifier && result.result == ContextResultKind::Acceptance
            })
    }) {
        return Err(AcceptViolation::UserData(identifier));
    }
    Ok(())
}
