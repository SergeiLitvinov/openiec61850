//! Caller-owned ACSE state, retaining only canonical application-context bytes.
use super::{
    AssociationState, Violation, abortable, associate_state, release_state, require_state,
    validate_context,
};
use crate::{
    AcseError, AcseSliceError, BorrowedAbort, BorrowedAssociateRequest, BorrowedAssociateResponse,
    BorrowedReleaseRequest, BorrowedReleaseResponse, DecodeLimits, DecodedBorrowedAssociateRequest,
    DecodedBorrowedAssociateResponse, decode_abort_borrowed, decode_associate_request_borrowed,
    decode_associate_response_borrowed, decode_release_request_borrowed,
    decode_release_response_borrowed, encode_abort_into, encode_associate_request_into,
    encode_associate_response_into, encode_release_request_into, encode_release_response_into,
};
use core::{error::Error, fmt};
use openiec61850_ber::ObjectIdentifierRef;
/// Association failure without allocated OID diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BorrowedAssociationError {
    /// APDU decoding or resource validation failed.
    Acse(AcseError),
    /// Encoder validation, encoded size overflow or exact output capacity failed.
    Encoding(AcseSliceError),
    /// Caller context storage cannot hold the complete canonical OID contents.
    StorageTooSmall {
        /// Required storage in bytes (no TLV header).
        required: usize,
    },
    /// Operation is invalid in the current state.
    InvalidState {
        /// Required state.
        expected: AssociationState,
        /// Current state.
        actual: AssociationState,
    },
    /// AARE selected a context different from AARQ, including when rejected.
    ApplicationContextMismatch,
}
impl fmt::Display for BorrowedAssociationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acse(error) => error.fmt(f),
            Self::Encoding(error) => error.fmt(f),
            Self::StorageTooSmall { required } => {
                write!(f, "application-context storage requires {required} bytes")
            }
            Self::InvalidState { expected, actual } => {
                write!(f, "expected ACSE state {expected:?}, found {actual:?}")
            }
            Self::ApplicationContextMismatch => {
                f.write_str("AARE context differs from requested context")
            }
        }
    }
}
impl Error for BorrowedAssociationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acse(error) => Some(error),
            Self::Encoding(error) => Some(error),
            _ => None,
        }
    }
}
impl From<AcseError> for BorrowedAssociationError {
    fn from(error: AcseError) -> Self {
        Self::Acse(error)
    }
}
impl From<AcseSliceError> for BorrowedAssociationError {
    fn from(error: AcseSliceError) -> Self {
        Self::Encoding(error)
    }
}
impl From<Violation> for BorrowedAssociationError {
    fn from(error: Violation) -> Self {
        match error {
            Violation::InvalidState { expected, actual } => Self::InvalidState { expected, actual },
            Violation::MissingContext => {
                Self::Acse(AcseError::MissingField("requested application context"))
            }
            Violation::ContextMismatch => Self::ApplicationContextMismatch,
        }
    }
}
struct Association<'a> {
    storage: &'a mut [u8],
    length: usize,
    state: AssociationState,
    limits: DecodeLimits,
}
impl fmt::Debug for Association<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Association")
            .field("state", &self.state)
            .field("context_bytes", &self.length)
            .field("capacity", &self.storage.len())
            .finish_non_exhaustive()
    }
}
impl<'a> Association<'a> {
    fn new(storage: &'a mut [u8], limits: DecodeLimits) -> Self {
        Self {
            storage,
            length: 0,
            state: AssociationState::Idle,
            limits,
        }
    }
    fn require(&self, state: AssociationState) -> Result<(), BorrowedAssociationError> {
        Ok(require_state(state, self.state)?)
    }
    fn abortable(&self) -> Result<(), BorrowedAssociationError> {
        Ok(abortable(self.state)?)
    }
    fn context(&self) -> Option<ObjectIdentifierRef<'_>> {
        if self.length == 0 {
            None
        } else {
            Some(
                ObjectIdentifierRef::from_ber_contents(&self.storage[..self.length])
                    .expect("retained context contents were completely validated"),
            )
        }
    }
    fn check_context(
        &self,
        received: ObjectIdentifierRef<'_>,
    ) -> Result<(), BorrowedAssociationError> {
        Ok(validate_context(self.context(), received)?)
    }
    fn context_capacity(
        &self,
        context: ObjectIdentifierRef<'_>,
    ) -> Result<usize, BorrowedAssociationError> {
        let required = context.encoded_contents_len();
        if self.storage.len() < required {
            Err(BorrowedAssociationError::StorageTooSmall { required })
        } else {
            Ok(required)
        }
    }
    fn retain_context(&mut self, context: ObjectIdentifierRef<'_>, length: usize) {
        context
            .encode_ber_contents_into(&mut self.storage[..length])
            .expect("validated OID and preflighted caller storage");
        self.length = length;
        self.state = AssociationState::AwaitingAssociateResponse;
    }
}
/// Initiator storing the proposed OID in caller bytes; no allocator is required.
/// All failed operations preserve state, retained context and caller output.
/// Reclaim storage by consuming the state machine with into_storage.
/// ~~~
/// use openiec61850_acse::*;
/// use openiec61850_acse::connection::{AssociationState, BorrowedInitiator};
/// use openiec61850_ber::ObjectIdentifierRef;
/// let mut context_storage = [0xa5; 16];
/// let mut output = [0xa5; 32];
/// let mut initiator = BorrowedInitiator::new(&mut context_storage);
/// let request = BorrowedAssociateRequest {
///     application_context: ObjectIdentifierRef::from_arcs(&[1, 2, 3])?,
///     called: None, calling: None, authentication: None,
///     application_context_names: BorrowedContextNames::default(),
///     implementation_information: None,
///     user_information: BorrowedExternals::from_slice(&[]),
/// };
/// assert_eq!(initiator.send_request(&request, &mut output)?, 8);
/// assert_eq!(initiator.state(), AssociationState::AwaitingAssociateResponse);
/// assert_eq!(&initiator.into_storage()[..2], &[0x2a, 3]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ~~~
#[derive(Debug)]
pub struct BorrowedInitiator<'a> {
    association: Association<'a>,
}
impl<'a> BorrowedInitiator<'a> {
    /// Create an idle initiator; construction does not write context storage.
    pub fn new(storage: &'a mut [u8]) -> Self {
        Self::with_limits(storage, DecodeLimits::default())
    }
    /// Create an idle initiator with explicit incoming APDU/directory/list limits.
    pub fn with_limits(storage: &'a mut [u8], limits: DecodeLimits) -> Self {
        Self {
            association: Association::new(storage, limits),
        }
    }
    /// Current association state.
    pub const fn state(&self) -> AssociationState {
        self.association.state
    }
    /// Proposed context, independently retained from the original request.
    pub fn requested_context(&self) -> Option<ObjectIdentifierRef<'_>> {
        self.association.context()
    }
    /// Return the entire caller context buffer, including its untouched tail.
    pub fn into_storage(self) -> &'a mut [u8] {
        self.association.storage
    }
    pub(crate) fn request_length(
        &self,
        request: &BorrowedAssociateRequest<'_>,
        capacity: usize,
    ) -> Result<usize, BorrowedAssociationError> {
        self.association.require(AssociationState::Idle)?;
        let required =
            crate::writer::measured(|writer| crate::association::encode_request(request, writer))?;
        self.association
            .context_capacity(request.application_context)?;
        if capacity < required {
            return Err(AcseSliceError::Output(
                openiec61850_ber::SliceEncodeError::BufferTooSmall { required },
            )
            .into());
        }
        Ok(required)
    }
    pub(crate) fn prepare_release(
        &self,
        request: BorrowedReleaseRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        self.association.require(AssociationState::Associated)?;
        Ok(encode_release_request_into(request, output)?)
    }
    pub(crate) fn commit_release(&mut self) {
        self.association.state = AssociationState::AwaitingReleaseResponse;
    }
    pub(crate) fn preview_release<'b>(
        &self,
        input: &'b [u8],
    ) -> Result<BorrowedReleaseResponse<'b>, BorrowedAssociationError> {
        self.association
            .require(AssociationState::AwaitingReleaseResponse)?;
        Ok(decode_release_response_borrowed(
            input,
            self.association.limits,
        )?)
    }
    /// Encode complete AARQ and retain its context only after all preflight succeeds.
    /// # Errors
    /// Non-idle state, encoding error or insufficient context/output storage.
    pub fn send_request(
        &mut self,
        request: &BorrowedAssociateRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        self.request_length(request, output.len())?;
        let length = self
            .association
            .context_capacity(request.application_context)?;
        let written = encode_associate_request_into(request, output)?;
        self.association
            .retain_context(request.application_context, length);
        Ok(written)
    }
    /// Validate AARE and commit acceptance/rejection; returned fields borrow input.
    /// # Errors
    /// Wrong state, invalid APDU/quotas or context mismatch; state is unchanged.
    pub fn receive_response<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<DecodedBorrowedAssociateResponse<'b>, BorrowedAssociationError> {
        self.association
            .require(AssociationState::AwaitingAssociateResponse)?;
        let response = decode_associate_response_borrowed(input, self.association.limits)?;
        self.association
            .check_context(response.application_context)?;
        self.association.state = associate_state(response.result);
        Ok(response)
    }
    /// Encode RLRQ from an established association.
    /// # Errors
    /// Invalid state or encoder/output failure; all caller output/state is preserved.
    pub fn send_release(
        &mut self,
        request: BorrowedReleaseRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        let written = self.prepare_release(request, output)?;
        self.commit_release();
        Ok(written)
    }
    /// Validate RLRE; NotFinished resumes the association, other reasons close it.
    /// # Errors
    /// Invalid state/APDU/quotas; no state changes.
    pub fn receive_release<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<BorrowedReleaseResponse<'b>, BorrowedAssociationError> {
        let response = self.preview_release(input)?;
        self.association.state = release_state(response.reason);
        Ok(response)
    }
    pub(crate) fn prepare_abort(
        &self,
        abort: BorrowedAbort<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        self.association.abortable()?;
        Ok(encode_abort_into(abort, output)?)
    }
    pub(crate) fn commit_abort(&mut self) {
        self.association.state = AssociationState::Aborted;
    }
    /// Encode ABRT during association negotiation, established operation or release.
    /// # Errors
    /// Invalid state or encoder/output failure; output/state is preserved.
    pub fn send_abort(
        &mut self,
        abort: BorrowedAbort<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        let written = self.prepare_abort(abort, output)?;
        self.commit_abort();
        Ok(written)
    }
    /// Validate peer ABRT and terminate the active association operation.
    /// # Errors
    /// Invalid state/APDU/quotas; no state changes.
    pub fn receive_abort<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<BorrowedAbort<'b>, BorrowedAssociationError> {
        self.association.abortable()?;
        let abort = decode_abort_borrowed(input, self.association.limits)?;
        self.association.state = AssociationState::Aborted;
        Ok(abort)
    }
}
/// Responder retaining request context independently from received AARQ storage.
/// Application policy explicitly selects AARE and RLRE; no policy is inferred.
#[derive(Debug)]
pub struct BorrowedResponder<'a> {
    association: Association<'a>,
}
impl<'a> BorrowedResponder<'a> {
    /// Create an idle responder without writing context storage.
    pub fn new(storage: &'a mut [u8]) -> Self {
        Self::with_limits(storage, DecodeLimits::default())
    }
    /// Create an idle responder with explicit decoder limits.
    pub fn with_limits(storage: &'a mut [u8], limits: DecodeLimits) -> Self {
        Self {
            association: Association::new(storage, limits),
        }
    }
    /// Current association state.
    pub const fn state(&self) -> AssociationState {
        self.association.state
    }
    /// Independently retained context from the accepted incoming AARQ.
    pub fn requested_context(&self) -> Option<ObjectIdentifierRef<'_>> {
        self.association.context()
    }
    /// Reclaim all caller context bytes, including untouched tail capacity.
    pub fn into_storage(self) -> &'a mut [u8] {
        self.association.storage
    }
    /// Validate complete AARQ before retaining its context and awaiting a decision.
    /// # Errors
    /// Non-idle state, invalid APDU/quotas or insufficient context storage.
    pub fn receive_request<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<DecodedBorrowedAssociateRequest<'b>, BorrowedAssociationError> {
        self.association.require(AssociationState::Idle)?;
        let request = decode_associate_request_borrowed(input, self.association.limits)?;
        let length = self
            .association
            .context_capacity(request.application_context)?;
        self.association
            .retain_context(request.application_context, length);
        Ok(request)
    }
    pub(crate) fn prepare_response(
        &self,
        response: &BorrowedAssociateResponse<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        self.association
            .require(AssociationState::AwaitingAssociateResponse)?;
        self.association
            .check_context(response.application_context)?;
        Ok(encode_associate_response_into(response, output)?)
    }
    pub(crate) fn commit_response(&mut self, result: crate::AssociateResult) {
        self.association.state = associate_state(result);
    }
    pub(crate) fn prepare_release(
        &self,
        response: BorrowedReleaseResponse<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        self.association
            .require(AssociationState::AwaitingReleaseResponse)?;
        Ok(encode_release_response_into(response, output)?)
    }
    pub(crate) fn commit_release(&mut self, reason: Option<crate::ReleaseResponseReason>) {
        self.association.state = release_state(reason);
    }
    /// Validate matching context, encode AARE and commit acceptance/rejection.
    /// # Errors
    /// Invalid state/context/encoding/output; all state/storage/output stays unchanged.
    pub fn send_response(
        &mut self,
        response: &BorrowedAssociateResponse<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        let written = self.prepare_response(response, output)?;
        self.commit_response(response.result);
        Ok(written)
    }
    /// Validate RLRQ from an established association and await explicit RLRE.
    /// # Errors
    /// Invalid state/APDU/quotas; no state changes.
    pub fn receive_release<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<BorrowedReleaseRequest<'b>, BorrowedAssociationError> {
        self.association.require(AssociationState::Associated)?;
        let request = decode_release_request_borrowed(input, self.association.limits)?;
        self.association.state = AssociationState::AwaitingReleaseResponse;
        Ok(request)
    }
    /// Encode RLRE; NotFinished resumes, other reasons close the association.
    /// # Errors
    /// Invalid state or encoder/output failure; all output/state is preserved.
    pub fn send_release(
        &mut self,
        response: BorrowedReleaseResponse<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        let written = self.prepare_release(response, output)?;
        self.commit_release(response.reason);
        Ok(written)
    }
    pub(crate) fn prepare_abort(
        &self,
        abort: BorrowedAbort<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        self.association.abortable()?;
        Ok(encode_abort_into(abort, output)?)
    }
    pub(crate) fn commit_abort(&mut self) {
        self.association.state = AssociationState::Aborted;
    }
    /// Encode ABRT during negotiation, established operation or release.
    /// # Errors
    /// Invalid state or encoder/output failure; all output/state is preserved.
    pub fn send_abort(
        &mut self,
        abort: BorrowedAbort<'_>,
        output: &mut [u8],
    ) -> Result<usize, BorrowedAssociationError> {
        let written = self.prepare_abort(abort, output)?;
        self.commit_abort();
        Ok(written)
    }
    /// Validate ABRT and terminate an active association operation.
    /// # Errors
    /// Invalid state/APDU/quotas; no state changes.
    pub fn receive_abort<'b>(
        &mut self,
        input: &'b [u8],
    ) -> Result<BorrowedAbort<'b>, BorrowedAssociationError> {
        self.association.abortable()?;
        let abort = decode_abort_borrowed(input, self.association.limits)?;
        self.association.state = AssociationState::Aborted;
        Ok(abort)
    }
}
