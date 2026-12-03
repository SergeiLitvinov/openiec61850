//! Core negotiation retaining only canonical proposal metadata in caller storage.
use super::{AcceptViolation, ConnectionState, validate_accept_views};
use crate::borrowed::measured;
use crate::borrowed_connection::encode_request;
use crate::{
    BorrowedConnectAccept, BorrowedConnectRequest, BorrowedContexts, BorrowedUserAbort,
    DecodeLimits, DecodedBorrowedConnectAccept, DecodedBorrowedConnectRequest,
    DecodedBorrowedUserAbort, PresentationError, PresentationSliceError, ProviderAbort,
    decode_connect_accept_borrowed, decode_connect_request_borrowed,
    decode_provider_abort_with_limits, decode_user_abort_borrowed, encode_connect_accept_into,
    encode_connect_request_into, encode_provider_abort_into, encode_user_abort_into, enforce_limit,
};
use core::{error::Error, fmt};
use openiec61850_ber::SliceEncodeError;

/// Core negotiation failure, without allocated OID diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BorrowedConnectionError {
    /// Wire decoding or configured quota failed.
    Presentation(PresentationError),
    /// Encoding validation, overflow or complete output capacity failed.
    Encoding(PresentationSliceError),
    /// Caller proposal storage cannot hold complete canonical metadata.
    StorageTooSmall {
        /// Required proposal storage size in bytes.
        required: usize,
    },
    /// Operation is invalid in the current state.
    InvalidState {
        /// Required state.
        expected: ConnectionState,
        /// Actual state.
        actual: ConnectionState,
    },
    /// CPA result count differs from the proposed context count.
    ResultCountMismatch {
        /// Offered contexts.
        proposed: usize,
        /// Supplied results.
        received: usize,
    },
    /// The corresponding CPA result selected an unoffered syntax.
    UnofferedTransferSyntax(i64),
    /// CPA user data refers to a context that was not accepted.
    UserDataOnUnacceptedContext(i64),
}
impl fmt::Display for BorrowedConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Presentation(error) => error.fmt(f),
            Self::Encoding(error) => error.fmt(f),
            Self::StorageTooSmall { required } => {
                write!(f, "proposal storage requires {required} bytes")
            }
            Self::InvalidState { expected, actual } => {
                write!(f, "expected state {expected:?}, found {actual:?}")
            }
            Self::ResultCountMismatch { proposed, received } => {
                write!(f, "received {received} results for {proposed} contexts")
            }
            Self::UnofferedTransferSyntax(identifier) => {
                write!(f, "context {identifier} selected an unoffered syntax")
            }
            Self::UserDataOnUnacceptedContext(identifier) => {
                write!(f, "CPA user data uses unaccepted context {identifier}")
            }
        }
    }
}
impl Error for BorrowedConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Presentation(error) => Some(error),
            Self::Encoding(error) => Some(error),
            _ => None,
        }
    }
}
impl From<PresentationError> for BorrowedConnectionError {
    fn from(error: PresentationError) -> Self {
        Self::Presentation(error)
    }
}
impl From<PresentationSliceError> for BorrowedConnectionError {
    fn from(error: PresentationSliceError) -> Self {
        Self::Encoding(error)
    }
}
impl From<AcceptViolation<'_>> for BorrowedConnectionError {
    fn from(error: AcceptViolation<'_>) -> Self {
        match error {
            AcceptViolation::Count { proposed, received } => {
                Self::ResultCountMismatch { proposed, received }
            }
            AcceptViolation::Syntax { identifier, syntax } => {
                let _ = syntax;
                Self::UnofferedTransferSyntax(identifier)
            }
            AcceptViolation::UserData(identifier) => Self::UserDataOnUnacceptedContext(identifier),
        }
    }
}
struct Negotiation<'a> {
    state: ConnectionState,
    storage: &'a mut [u8],
    length: usize,
    limits: DecodeLimits,
}
impl fmt::Debug for Negotiation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Negotiation")
            .field("state", &self.state)
            .field("proposal_bytes", &self.length)
            .field("capacity", &self.storage.len())
            .finish_non_exhaustive()
    }
}
fn metadata(contexts: BorrowedContexts<'_>) -> BorrowedConnectRequest<'_> {
    BorrowedConnectRequest {
        calling_selector: None,
        called_selector: None,
        contexts,
        user_data: None,
    }
}
impl<'a> Negotiation<'a> {
    fn new(storage: &'a mut [u8], limits: DecodeLimits) -> Self {
        Self {
            state: ConnectionState::Idle,
            storage,
            length: 0,
            limits,
        }
    }
    fn require(&self, expected: ConnectionState) -> Result<(), BorrowedConnectionError> {
        if self.state == expected {
            Ok(())
        } else {
            Err(BorrowedConnectionError::InvalidState {
                expected,
                actual: self.state,
            })
        }
    }
    fn abortable(&self) -> Result<(), BorrowedConnectionError> {
        if matches!(
            self.state,
            ConnectionState::AwaitingAccept | ConnectionState::Established
        ) {
            Ok(())
        } else {
            self.require(ConnectionState::Established)
        }
    }
    fn proposal_size(
        &self,
        contexts: BorrowedContexts<'_>,
    ) -> Result<usize, BorrowedConnectionError> {
        enforce_limit(contexts.len(), self.limits.max_contexts, "context count")?;
        for context in contexts.iter() {
            enforce_limit(
                context.transfer_syntaxes.len(),
                self.limits.max_transfer_syntaxes_per_context,
                "transfer syntax count",
            )?;
        }
        let length = measured(|writer| encode_request(metadata(contexts), writer))?;
        if length > self.storage.len() {
            return Err(BorrowedConnectionError::StorageTooSmall { required: length });
        }
        Ok(length)
    }
    fn retain(&mut self, contexts: BorrowedContexts<'_>) -> Result<(), BorrowedConnectionError> {
        // Entire metadata was already validated and capacity checked before mutation.
        self.length = encode_connect_request_into(metadata(contexts), self.storage)?;
        self.state = ConnectionState::AwaitingAccept;
        Ok(())
    }
    fn proposed(&self) -> Result<BorrowedContexts<'_>, BorrowedConnectionError> {
        if self.length == 0 {
            return Ok(BorrowedContexts::from_slice(&[]));
        }
        Ok(decode_connect_request_borrowed(&self.storage[..self.length], self.limits)?.contexts)
    }
    fn validate(&self, accept: BorrowedConnectAccept<'_>) -> Result<(), BorrowedConnectionError> {
        validate_accept_views(
            self.proposed()?,
            accept.context_results,
            accept.user_data.map(|data| data.context_identifier),
        )
        .map_err(Into::into)
    }
}

/// Caller-storage initiating negotiation. No payload/selector is retained.
/// Proposal metadata survives reuse of CP source/output buffers. Drop or call
/// `into_storage` before reusing storage; returning it does not zeroize its contents.
#[derive(Debug)]
pub struct BorrowedInitiator<'a> {
    inner: Negotiation<'a>,
}
impl<'a> BorrowedInitiator<'a> {
    pub(crate) fn commit_abort(&mut self) {
        self.inner.state = ConnectionState::Aborted;
    }
    /// Create idle state using explicit proposal bytes and wire quotas.
    pub fn new(storage: &'a mut [u8], limits: DecodeLimits) -> Self {
        Self {
            inner: Negotiation::new(storage, limits),
        }
    }
    /// Current observable state.
    pub const fn state(&self) -> ConnectionState {
        self.inner.state
    }
    /// Complete retained proposal view borrowing this state.
    /// # Errors
    /// Internal proposal decoding failed.
    pub fn proposed_contexts(&self) -> Result<BorrowedContexts<'_>, BorrowedConnectionError> {
        self.inner.proposed()
    }
    /// Return caller storage without clearing it.
    pub fn into_storage(self) -> &'a mut [u8] {
        self.inner.storage
    }
    /// Encode ARU and commit Aborted only after successful complete output.
    /// # Errors
    /// Invalid state, ARU or output capacity; state/output stay unchanged.
    pub fn send_user_abort_into(
        &mut self,
        abort: BorrowedUserAbort<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        self.inner.abortable()?;
        let length = encode_user_abort_into(abort, output)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(length)
    }
    /// Validate received ARU before committing Aborted.
    /// # Errors
    /// Invalid state, malformed ARU or quota failure; state stays unchanged.
    pub fn receive_user_abort<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<DecodedBorrowedUserAbort<'b>, BorrowedConnectionError> {
        self.inner.abortable()?;
        let abort = decode_user_abort_borrowed(input, self.inner.limits)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(abort)
    }
    /// Encode ARP and commit Aborted after successful complete output.
    /// # Errors
    /// Invalid state, ARP or output capacity; state/output stay unchanged.
    pub fn send_provider_abort_into(
        &mut self,
        abort: ProviderAbort,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        self.inner.abortable()?;
        let length = encode_provider_abort_into(abort, output)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(length)
    }
    /// Validate received ARP before committing Aborted.
    /// # Errors
    /// Invalid state, malformed ARP or quota failure; state stays unchanged.
    pub fn receive_provider_abort(
        &mut self,
        input: &[u8],
    ) -> Result<ProviderAbort, BorrowedConnectionError> {
        self.inner.abortable()?;
        let abort = decode_provider_abort_with_limits(input, self.inner.limits)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(abort)
    }
}

/// Caller-storage responding negotiation. No payload/selector is retained.
/// Proposal metadata survives reuse of CP source/output buffers. Drop or call
/// `into_storage` before reusing storage; returning it does not zeroize its contents.
#[derive(Debug)]
pub struct BorrowedResponder<'a> {
    inner: Negotiation<'a>,
}
impl<'a> BorrowedResponder<'a> {
    pub(crate) fn commit_abort(&mut self) {
        self.inner.state = ConnectionState::Aborted;
    }
    /// Create idle state using explicit proposal bytes and wire quotas.
    pub fn new(storage: &'a mut [u8], limits: DecodeLimits) -> Self {
        Self {
            inner: Negotiation::new(storage, limits),
        }
    }
    /// Current observable state.
    pub const fn state(&self) -> ConnectionState {
        self.inner.state
    }
    /// Complete retained proposal view borrowing this state.
    /// # Errors
    /// Internal proposal decoding failed.
    pub fn proposed_contexts(&self) -> Result<BorrowedContexts<'_>, BorrowedConnectionError> {
        self.inner.proposed()
    }
    /// Return caller storage without clearing it.
    pub fn into_storage(self) -> &'a mut [u8] {
        self.inner.storage
    }
    /// Encode ARU and commit Aborted only after successful complete output.
    /// # Errors
    /// Invalid state, ARU or output capacity; state/output stay unchanged.
    pub fn send_user_abort_into(
        &mut self,
        abort: BorrowedUserAbort<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        self.inner.abortable()?;
        let length = encode_user_abort_into(abort, output)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(length)
    }
    /// Validate received ARU before committing Aborted.
    /// # Errors
    /// Invalid state, malformed ARU or quota failure; state stays unchanged.
    pub fn receive_user_abort<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<DecodedBorrowedUserAbort<'b>, BorrowedConnectionError> {
        self.inner.abortable()?;
        let abort = decode_user_abort_borrowed(input, self.inner.limits)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(abort)
    }
    /// Encode ARP and commit Aborted after successful complete output.
    /// # Errors
    /// Invalid state, ARP or output capacity; state/output stay unchanged.
    pub fn send_provider_abort_into(
        &mut self,
        abort: ProviderAbort,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        self.inner.abortable()?;
        let length = encode_provider_abort_into(abort, output)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(length)
    }
    /// Validate received ARP before committing Aborted.
    /// # Errors
    /// Invalid state, malformed ARP or quota failure; state stays unchanged.
    pub fn receive_provider_abort(
        &mut self,
        input: &[u8],
    ) -> Result<ProviderAbort, BorrowedConnectionError> {
        self.inner.abortable()?;
        let abort = decode_provider_abort_with_limits(input, self.inner.limits)?;
        self.inner.state = ConnectionState::Aborted;
        Ok(abort)
    }
}

impl BorrowedInitiator<'_> {
    pub(crate) fn request_length(
        &self,
        request: BorrowedConnectRequest<'_>,
        capacity: usize,
    ) -> Result<usize, BorrowedConnectionError> {
        self.inner.require(ConnectionState::Idle)?;
        let required = measured(|writer| encode_request(request, writer))?;
        enforce_limit(required, self.inner.limits.max_pdu_size, "PDU size")?;
        self.inner.proposal_size(request.contexts)?;
        if required > capacity {
            return Err(
                PresentationSliceError::Output(SliceEncodeError::BufferTooSmall { required })
                    .into(),
            );
        }
        Ok(required)
    }

    /// Encode CP and retain only canonical context metadata. Both capacities and
    /// all validation are checked before modifying proposal storage, output or state.
    /// # Errors
    /// Invalid state/proposal/quotas, storage size or complete output capacity.
    pub fn send_request_into(
        &mut self,
        request: BorrowedConnectRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        self.request_length(request, output.len())?;
        let length = encode_connect_request_into(request, output)?;
        self.inner.retain(request.contexts)?;
        Ok(length)
    }
    /// Validate CPA count, offered syntax and accepted user-data context, then establish.
    /// # Errors
    /// Invalid state, wire/quotas or negotiation semantics; state stays unchanged.
    pub fn receive_accept<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedBorrowedConnectAccept<'a>, BorrowedConnectionError> {
        self.inner.require(ConnectionState::AwaitingAccept)?;
        let accept = decode_connect_accept_borrowed(input, self.inner.limits)?;
        self.inner.validate(BorrowedConnectAccept {
            responding_selector: accept.responding_selector,
            context_results: accept.context_results,
            user_data: accept.user_data,
        })?;
        self.inner.state = ConnectionState::Established;
        Ok(accept)
    }
}
impl BorrowedResponder<'_> {
    pub(crate) fn prepare_accept(
        &self,
        accept: BorrowedConnectAccept<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        self.inner.require(ConnectionState::AwaitingAccept)?;
        self.inner.validate(accept)?;
        let required =
            measured(|writer| crate::borrowed_connection::encode_accept(accept, writer))?;
        enforce_limit(required, self.inner.limits.max_pdu_size, "PDU size")?;
        let length = encode_connect_accept_into(accept, output)?;
        Ok(length)
    }
    pub(crate) fn commit_accept(&mut self) {
        self.inner.state = ConnectionState::Established;
    }

    /// Decode the entire CP and retain canonical proposal metadata before advancing.
    /// The returned request borrows input, which can be reused after its view is consumed.
    /// # Errors
    /// Invalid state, wire/quotas or storage capacity; storage/state stay unchanged.
    pub fn receive_request<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedBorrowedConnectRequest<'a>, BorrowedConnectionError> {
        self.inner.require(ConnectionState::Idle)?;
        let request = decode_connect_request_borrowed(input, self.inner.limits)?;
        self.inner.proposal_size(request.contexts)?;
        self.inner.retain(request.contexts)?;
        Ok(request)
    }
    /// Validate negotiation semantics and encode CPA before establishing.
    /// # Errors
    /// Invalid state, semantic/wire/quotas or output capacity; state/output stay unchanged.
    pub fn send_accept_into(
        &mut self,
        accept: BorrowedConnectAccept<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedConnectionError> {
        let length = self.prepare_accept(accept, output)?;
        self.inner.state = ConnectionState::Established;
        Ok(length)
    }
}
