//! Presentation connection negotiation state machines.
//!
//! Standard baseline: ITU-T X.226 (07/1994), Amendments 1-2 (1997), and
//! Corrigendum 1 (07/2015). Verification: `OPEN-NORMATIVE`.

#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_ber::ObjectIdentifier;

use super::{AcceptViolation, ConnectionState, validate_accept_views};
use crate::{
    ConnectAccept, ConnectRequest, ContextDefinition, ContextResult, DecodeLimits,
    DecodedConnectAccept, DecodedConnectRequest, DecodedUserAbort, PresentationError,
    ProviderAbort, UserAbort, decode_connect_accept_with_limits,
    decode_connect_request_with_limits, decode_provider_abort_with_limits,
    decode_user_abort_with_limits, encode_connect_accept, encode_connect_request,
    encode_provider_abort, encode_user_abort,
};

/// Semantic presentation negotiation failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionError {
    /// A wire PDU could not be encoded or decoded.
    Presentation(PresentationError),
    /// The requested operation is not valid in the current state.
    InvalidState {
        /// State required by the operation.
        expected: ConnectionState,
        /// Actual connection state.
        actual: ConnectionState,
    },
    /// CPA result count does not match the CP context count.
    ResultCountMismatch {
        /// Number of contexts proposed in CP.
        proposed: usize,
        /// Number of results returned in CPA.
        received: usize,
    },
    /// CPA selected a transfer syntax that was not proposed for this context.
    UnofferedTransferSyntax {
        /// Presentation context identifier from the corresponding CP entry.
        context_identifier: i64,
        /// Transfer syntax selected by CPA.
        transfer_syntax: ObjectIdentifier,
    },
    /// CPA user data names a context that was not accepted.
    UserDataOnUnacceptedContext(i64),
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Presentation(error) => error.fmt(formatter),
            Self::InvalidState { expected, actual } => {
                write!(formatter, "expected state {expected:?}, found {actual:?}")
            }
            Self::ResultCountMismatch { proposed, received } => write!(
                formatter,
                "received {received} presentation results for {proposed} proposed contexts"
            ),
            Self::UnofferedTransferSyntax {
                context_identifier,
                transfer_syntax,
            } => write!(
                formatter,
                "context {context_identifier} selected unoffered transfer syntax {transfer_syntax}"
            ),
            Self::UserDataOnUnacceptedContext(identifier) => write!(
                formatter,
                "CPA user data uses unaccepted presentation context {identifier}"
            ),
        }
    }
}

impl Error for ConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Presentation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PresentationError> for ConnectionError {
    fn from(error: PresentationError) -> Self {
        Self::Presentation(error)
    }
}

fn invalid_state(expected: ConnectionState, actual: ConnectionState) -> ConnectionError {
    ConnectionError::InvalidState { expected, actual }
}

fn ensure_abortable(state: ConnectionState) -> Result<(), ConnectionError> {
    if matches!(
        state,
        ConnectionState::AwaitingAccept | ConnectionState::Established
    ) {
        Ok(())
    } else {
        Err(invalid_state(ConnectionState::Established, state))
    }
}

fn validate_accept(
    proposed: &[ContextDefinition],
    results: &[ContextResult],
    user_data_context: Option<i64>,
) -> Result<(), ConnectionError> {
    validate_accept_views(
        crate::BorrowedContexts::from_owned(proposed),
        crate::BorrowedContextResults::from_owned(results),
        user_data_context,
    )
    .map_err(|error| match error {
        AcceptViolation::Count { proposed, received } => {
            ConnectionError::ResultCountMismatch { proposed, received }
        }
        AcceptViolation::Syntax { identifier, syntax } => {
            ConnectionError::UnofferedTransferSyntax {
                context_identifier: identifier,
                transfer_syntax: syntax.to_owned(),
            }
        }
        AcceptViolation::UserData(identifier) => {
            ConnectionError::UserDataOnUnacceptedContext(identifier)
        }
    })
}

/// Initiating side of normal-mode presentation connection negotiation.
#[derive(Clone, Debug, Default)]
pub struct Initiator {
    state: ConnectionState,
    proposed: Vec<ContextDefinition>,
    limits: DecodeLimits,
}

impl Initiator {
    /// Creates an idle initiator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an idle initiator with explicit decoder limits.
    pub fn with_limits(limits: DecodeLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Returns the current negotiation state.
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// Encodes CP and advances to [`ConnectionState::AwaitingAccept`].
    ///
    /// The state and output remain unchanged on failure.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when called outside the idle state or CP validation fails.
    pub fn send_request(
        &mut self,
        request: ConnectRequest<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), ConnectionError> {
        if self.state != ConnectionState::Idle {
            return Err(invalid_state(ConnectionState::Idle, self.state));
        }
        let mut encoded = Vec::new();
        encode_connect_request(request, &mut encoded)?;
        self.proposed = request.contexts.to_vec();
        self.state = ConnectionState::AwaitingAccept;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes and validates CPA, then advances to [`ConnectionState::Established`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] for an invalid state, malformed CPA, mismatched result count,
    /// an unoffered transfer syntax, or user data on an unaccepted context.
    pub fn receive_accept<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedConnectAccept<'a>, ConnectionError> {
        if self.state != ConnectionState::AwaitingAccept {
            return Err(invalid_state(ConnectionState::AwaitingAccept, self.state));
        }
        let accept = decode_connect_accept_with_limits(input, self.limits)?;
        validate_accept(
            &self.proposed,
            &accept.context_results,
            accept.user_data.map(|data| data.context_identifier),
        )?;
        self.state = ConnectionState::Established;
        Ok(accept)
    }

    /// Encodes a user abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARU encoding fails.
    pub fn send_user_abort(
        &mut self,
        abort: UserAbort<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), ConnectionError> {
        ensure_abortable(self.state)?;
        let mut encoded = Vec::new();
        encode_user_abort(abort, &mut encoded)?;
        self.state = ConnectionState::Aborted;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes a user abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARU is malformed.
    pub fn receive_user_abort<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedUserAbort<'a>, ConnectionError> {
        ensure_abortable(self.state)?;
        let abort = decode_user_abort_with_limits(input, self.limits)?;
        self.state = ConnectionState::Aborted;
        Ok(abort)
    }

    /// Decodes a provider abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARP is malformed.
    pub fn receive_provider_abort(
        &mut self,
        input: &[u8],
    ) -> Result<ProviderAbort, ConnectionError> {
        ensure_abortable(self.state)?;
        let abort = decode_provider_abort_with_limits(input, self.limits)?;
        self.state = ConnectionState::Aborted;
        Ok(abort)
    }

    /// Encodes a provider abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARP validation fails.
    pub fn send_provider_abort(
        &mut self,
        abort: ProviderAbort,
        output: &mut Vec<u8>,
    ) -> Result<(), ConnectionError> {
        ensure_abortable(self.state)?;
        let mut encoded = Vec::new();
        encode_provider_abort(abort, &mut encoded)?;
        self.state = ConnectionState::Aborted;
        output.extend_from_slice(&encoded);
        Ok(())
    }
}

/// Responding side of normal-mode presentation connection negotiation.
#[derive(Clone, Debug, Default)]
pub struct Responder {
    state: ConnectionState,
    proposed: Vec<ContextDefinition>,
    limits: DecodeLimits,
}

impl Responder {
    /// Creates an idle responder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an idle responder with explicit decoder limits.
    pub fn with_limits(limits: DecodeLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Returns the current negotiation state.
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// Decodes CP and advances to [`ConnectionState::AwaitingAccept`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when called outside the idle state or CP is malformed.
    pub fn receive_request<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedConnectRequest<'a>, ConnectionError> {
        if self.state != ConnectionState::Idle {
            return Err(invalid_state(ConnectionState::Idle, self.state));
        }
        let request = decode_connect_request_with_limits(input, self.limits)?;
        self.proposed.clone_from(&request.contexts);
        self.state = ConnectionState::AwaitingAccept;
        Ok(request)
    }

    /// Validates and encodes CPA, then advances to [`ConnectionState::Established`].
    ///
    /// The state and output remain unchanged on failure.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] for invalid state or context negotiation results.
    pub fn send_accept(
        &mut self,
        accept: ConnectAccept<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), ConnectionError> {
        if self.state != ConnectionState::AwaitingAccept {
            return Err(invalid_state(ConnectionState::AwaitingAccept, self.state));
        }
        validate_accept(
            &self.proposed,
            accept.context_results,
            accept.user_data.map(|data| data.context_identifier),
        )?;
        let mut encoded = Vec::new();
        encode_connect_accept(accept, &mut encoded)?;
        self.state = ConnectionState::Established;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Encodes a user abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARU encoding fails.
    pub fn send_user_abort(
        &mut self,
        abort: UserAbort<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), ConnectionError> {
        ensure_abortable(self.state)?;
        let mut encoded = Vec::new();
        encode_user_abort(abort, &mut encoded)?;
        self.state = ConnectionState::Aborted;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes a user abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARU is malformed.
    pub fn receive_user_abort<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedUserAbort<'a>, ConnectionError> {
        ensure_abortable(self.state)?;
        let abort = decode_user_abort_with_limits(input, self.limits)?;
        self.state = ConnectionState::Aborted;
        Ok(abort)
    }

    /// Encodes a provider abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARP validation fails.
    pub fn send_provider_abort(
        &mut self,
        abort: ProviderAbort,
        output: &mut Vec<u8>,
    ) -> Result<(), ConnectionError> {
        ensure_abortable(self.state)?;
        let mut encoded = Vec::new();
        encode_provider_abort(abort, &mut encoded)?;
        self.state = ConnectionState::Aborted;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes a provider abort and advances to [`ConnectionState::Aborted`].
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionError`] when no negotiation is active or ARP is malformed.
    pub fn receive_provider_abort(
        &mut self,
        input: &[u8],
    ) -> Result<ProviderAbort, ConnectionError> {
        ensure_abortable(self.state)?;
        let abort = decode_provider_abort_with_limits(input, self.limits)?;
        self.state = ConnectionState::Aborted;
        Ok(abort)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContextResultKind, PresentationData};

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("valid test OID")
    }

    fn context() -> ContextDefinition {
        ContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: vec![oid(&[2, 1, 1])],
        }
    }

    #[test]
    fn establishes_both_sides() {
        let contexts = [context()];
        let request = ConnectRequest {
            calling_selector: None,
            called_selector: None,
            contexts: &contexts,
            user_data: None,
        };
        let mut initiator = Initiator::new();
        let mut cp = Vec::new();
        initiator.send_request(request, &mut cp).expect("send CP");

        let mut responder = Responder::new();
        responder.receive_request(&cp).expect("receive CP");
        let results = [ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(oid(&[2, 1, 1])),
            provider_reason: None,
        }];
        let accept = ConnectAccept {
            responding_selector: None,
            context_results: &results,
            user_data: Some(PresentationData {
                context_identifier: 3,
                single_asn1_type: &[0x61, 0],
            }),
        };
        let mut cpa = Vec::new();
        responder.send_accept(accept, &mut cpa).expect("send CPA");
        initiator.receive_accept(&cpa).expect("receive CPA");

        assert_eq!(initiator.state(), ConnectionState::Established);
        assert_eq!(responder.state(), ConnectionState::Established);
    }

    #[test]
    fn rejects_unoffered_transfer_syntax_without_advancing() {
        let contexts = [context()];
        let mut initiator = Initiator::new();
        let mut cp = Vec::new();
        initiator
            .send_request(
                ConnectRequest {
                    calling_selector: None,
                    called_selector: None,
                    contexts: &contexts,
                    user_data: None,
                },
                &mut cp,
            )
            .expect("send CP");
        let results = [ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(oid(&[1, 2, 3])),
            provider_reason: None,
        }];
        let mut cpa = Vec::new();
        encode_connect_accept(
            ConnectAccept {
                responding_selector: None,
                context_results: &results,
                user_data: None,
            },
            &mut cpa,
        )
        .expect("encode syntactically valid CPA");

        assert!(matches!(
            initiator.receive_accept(&cpa),
            Err(ConnectionError::UnofferedTransferSyntax { .. })
        ));
        assert_eq!(initiator.state(), ConnectionState::AwaitingAccept);
    }

    #[test]
    fn provider_abort_terminates_both_sides() {
        let contexts = [context()];
        let mut initiator = Initiator::new();
        let mut cp = Vec::new();
        initiator
            .send_request(
                ConnectRequest {
                    calling_selector: None,
                    called_selector: None,
                    contexts: &contexts,
                    user_data: None,
                },
                &mut cp,
            )
            .expect("send CP");
        let mut responder = Responder::new();
        responder.receive_request(&cp).expect("receive CP");

        let mut arp = Vec::new();
        responder
            .send_provider_abort(
                ProviderAbort {
                    reason: Some(crate::AbortReason::UnexpectedPpdu),
                    event_identifier: Some(0),
                },
                &mut arp,
            )
            .expect("send ARP");
        initiator.receive_provider_abort(&arp).expect("receive ARP");

        assert_eq!(initiator.state(), ConnectionState::Aborted);
        assert_eq!(responder.state(), ConnectionState::Aborted);
        assert!(matches!(
            initiator.receive_provider_abort(&arp),
            Err(ConnectionError::InvalidState { .. })
        ));
    }
}
