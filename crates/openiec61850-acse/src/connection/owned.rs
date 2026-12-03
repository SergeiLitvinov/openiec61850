//! Runtime-independent ACSE association state machines.
//!
//! Standard baseline: ITU-T X.227 (04/1995), Amendments 1-2 (1996-1997).
//! Verification: `OPEN-NORMATIVE`.

use super::{
    AssociationState, Violation, abortable, associate_state, release_state, validate_context,
};
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_ber::ObjectIdentifier;

use crate::{
    Abort, AcseError, AssociateRequest, AssociateResponse, DecodeLimits, DecodedAbort,
    DecodedAssociateRequest, DecodedAssociateResponse, DecodedReleaseRequest,
    DecodedReleaseResponse, ReleaseRequest, ReleaseResponse, decode_abort_with_limits,
    decode_associate_request_with_limits, decode_associate_response_with_limits,
    decode_release_request_with_limits, decode_release_response_with_limits, encode_abort,
    encode_associate_request, encode_associate_response, encode_release_request,
    encode_release_response,
};

/// Semantic association failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssociationError {
    /// An ACSE APDU codec failed.
    Acse(AcseError),
    /// Operation is invalid in the current state.
    InvalidState {
        /// Required state.
        expected: AssociationState,
        /// Actual state.
        actual: AssociationState,
    },
    /// AARE selected a context different from AARQ.
    ApplicationContextMismatch {
        /// Context proposed in AARQ.
        requested: ObjectIdentifier,
        /// Context returned in AARE.
        received: ObjectIdentifier,
    },
}

impl fmt::Display for AssociationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acse(error) => error.fmt(formatter),
            Self::InvalidState { expected, actual } => {
                write!(
                    formatter,
                    "expected ACSE state {expected:?}, found {actual:?}"
                )
            }
            Self::ApplicationContextMismatch {
                requested,
                received,
            } => write!(
                formatter,
                "AARE context {received} differs from requested context {requested}"
            ),
        }
    }
}

impl Error for AssociationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acse(error) => Some(error),
            _ => None,
        }
    }
}

impl From<AcseError> for AssociationError {
    fn from(error: AcseError) -> Self {
        Self::Acse(error)
    }
}

fn state_error(violation: Violation) -> AssociationError {
    match violation {
        Violation::InvalidState { expected, actual } => {
            AssociationError::InvalidState { expected, actual }
        }
        _ => unreachable!("state checks only return InvalidState"),
    }
}
fn ensure_abortable(state: AssociationState) -> Result<(), AssociationError> {
    abortable(state).map_err(state_error)
}
/// Initiating side of an ACSE association.
#[derive(Clone, Debug, Default)]
pub struct Initiator {
    state: AssociationState,
    requested_context: Option<ObjectIdentifier>,
    limits: DecodeLimits,
}

impl Initiator {
    /// Creates an idle initiator using default limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an idle initiator using explicit decoder limits.
    pub fn with_limits(limits: DecodeLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Returns the current association state.
    pub fn state(&self) -> AssociationState {
        self.state
    }

    /// Encodes AARQ and starts association negotiation.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside the idle state or if encoding fails.
    pub fn send_request(
        &mut self,
        request: AssociateRequest<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        super::require_state(AssociationState::Idle, self.state).map_err(state_error)?;
        let mut encoded = Vec::new();
        encode_associate_request(request, &mut encoded)?;
        self.requested_context = Some(request.application_context.clone());
        self.state = AssociationState::AwaitingAssociateResponse;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes AARE and completes or rejects association negotiation.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] for invalid state, malformed AARE, or context mismatch.
    pub fn receive_response<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedAssociateResponse<'a>, AssociationError> {
        super::require_state(AssociationState::AwaitingAssociateResponse, self.state)
            .map_err(state_error)?;
        let response = decode_associate_response_with_limits(input, self.limits)?;
        let requested = self
            .requested_context
            .as_ref()
            .ok_or(AcseError::MissingField("requested application context"))?;
        if validate_context(
            Some(requested.as_borrowed()),
            response.application_context.as_borrowed(),
        )
        .is_err()
        {
            return Err(AssociationError::ApplicationContextMismatch {
                requested: requested.clone(),
                received: response.application_context.clone(),
            });
        }
        self.state = associate_state(response.result);
        Ok(response)
    }

    /// Encodes RLRQ for an established association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside the associated state or if encoding fails.
    pub fn send_release(
        &mut self,
        request: ReleaseRequest<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        super::require_state(AssociationState::Associated, self.state).map_err(state_error)?;
        let mut encoded = Vec::new();
        encode_release_request(request, &mut encoded)?;
        self.state = AssociationState::AwaitingReleaseResponse;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes RLRE and closes or resumes the association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside release negotiation or for malformed RLRE.
    pub fn receive_release<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedReleaseResponse<'a>, AssociationError> {
        super::require_state(AssociationState::AwaitingReleaseResponse, self.state)
            .map_err(state_error)?;
        let response = decode_release_response_with_limits(input, self.limits)?;
        self.state = release_state(response.reason);
        Ok(response)
    }

    /// Encodes ABRT and terminates the association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] when no association operation is active or encoding fails.
    pub fn send_abort(
        &mut self,
        abort: Abort<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        ensure_abortable(self.state)?;
        let mut encoded = Vec::new();
        encode_abort(abort, &mut encoded)?;
        self.state = AssociationState::Aborted;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes ABRT and terminates the association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] when no operation is active or ABRT is malformed.
    pub fn receive_abort<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedAbort<'a>, AssociationError> {
        ensure_abortable(self.state)?;
        let abort = decode_abort_with_limits(input, self.limits)?;
        self.state = AssociationState::Aborted;
        Ok(abort)
    }
}

/// Responding side of an ACSE association.
#[derive(Clone, Debug, Default)]
pub struct Responder {
    state: AssociationState,
    requested_context: Option<ObjectIdentifier>,
    limits: DecodeLimits,
}

impl Responder {
    /// Creates an idle responder using default limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an idle responder using explicit decoder limits.
    pub fn with_limits(limits: DecodeLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Returns the current association state.
    pub fn state(&self) -> AssociationState {
        self.state
    }

    /// Decodes AARQ and starts association negotiation.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside idle state or for malformed AARQ.
    pub fn receive_request<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedAssociateRequest<'a>, AssociationError> {
        super::require_state(AssociationState::Idle, self.state).map_err(state_error)?;
        let request = decode_associate_request_with_limits(input, self.limits)?;
        self.requested_context = Some(request.application_context.clone());
        self.state = AssociationState::AwaitingAssociateResponse;
        Ok(request)
    }

    /// Encodes AARE and completes or rejects association negotiation.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] for invalid state, context mismatch, or encoding failure.
    pub fn send_response(
        &mut self,
        response: AssociateResponse<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        super::require_state(AssociationState::AwaitingAssociateResponse, self.state)
            .map_err(state_error)?;
        let requested = self
            .requested_context
            .as_ref()
            .ok_or(AcseError::MissingField("requested application context"))?;
        if validate_context(
            Some(requested.as_borrowed()),
            response.application_context.as_borrowed(),
        )
        .is_err()
        {
            return Err(AssociationError::ApplicationContextMismatch {
                requested: requested.clone(),
                received: response.application_context.clone(),
            });
        }
        let mut encoded = Vec::new();
        encode_associate_response(response, &mut encoded)?;
        self.state = associate_state(response.result);
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes RLRQ from an established association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside associated state or for malformed RLRQ.
    pub fn receive_release<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedReleaseRequest<'a>, AssociationError> {
        super::require_state(AssociationState::Associated, self.state).map_err(state_error)?;
        let request = decode_release_request_with_limits(input, self.limits)?;
        self.state = AssociationState::AwaitingReleaseResponse;
        Ok(request)
    }

    /// Encodes RLRE and closes or resumes the association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside release negotiation or if encoding fails.
    pub fn send_release(
        &mut self,
        response: ReleaseResponse<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        super::require_state(AssociationState::AwaitingReleaseResponse, self.state)
            .map_err(state_error)?;
        let mut encoded = Vec::new();
        encode_release_response(response, &mut encoded)?;
        self.state = release_state(response.reason);
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Encodes ABRT and terminates the association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] when no operation is active or encoding fails.
    pub fn send_abort(
        &mut self,
        abort: Abort<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        ensure_abortable(self.state)?;
        let mut encoded = Vec::new();
        encode_abort(abort, &mut encoded)?;
        self.state = AssociationState::Aborted;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decodes ABRT and terminates the association.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] when no operation is active or ABRT is malformed.
    pub fn receive_abort<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<DecodedAbort<'a>, AssociationError> {
        ensure_abortable(self.state)?;
        let abort = decode_abort_with_limits(input, self.limits)?;
        self.state = AssociationState::Aborted;
        Ok(abort)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AssociateDiagnostic, AssociateResult, ReleaseRequestReason, ReleaseResponseReason,
    };

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("valid OID")
    }

    #[test]
    fn establishes_and_releases_association() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let mut initiator = Initiator::new();
        let mut request_bytes = Vec::new();
        initiator
            .send_request(
                AssociateRequest {
                    application_context: &context,
                    called: None,
                    calling: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &[],
                },
                &mut request_bytes,
            )
            .expect("send AARQ");
        let mut responder = Responder::new();
        responder
            .receive_request(&request_bytes)
            .expect("receive AARQ");
        let mut response_bytes = Vec::new();
        responder
            .send_response(
                AssociateResponse {
                    application_context: &context,
                    result: AssociateResult::Accepted,
                    diagnostic: AssociateDiagnostic::User(0),
                    responding: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &[],
                },
                &mut response_bytes,
            )
            .expect("send AARE");
        initiator
            .receive_response(&response_bytes)
            .expect("receive AARE");
        assert_eq!(initiator.state(), AssociationState::Associated);
        assert_eq!(responder.state(), AssociationState::Associated);

        let mut release_request_bytes = Vec::new();
        initiator
            .send_release(
                ReleaseRequest {
                    reason: Some(ReleaseRequestReason::Normal),
                    user_information: &[],
                },
                &mut release_request_bytes,
            )
            .expect("send RLRQ");
        responder
            .receive_release(&release_request_bytes)
            .expect("receive RLRQ");
        let mut release_response_bytes = Vec::new();
        responder
            .send_release(
                ReleaseResponse {
                    reason: Some(ReleaseResponseReason::Normal),
                    user_information: &[],
                },
                &mut release_response_bytes,
            )
            .expect("send RLRE");
        initiator
            .receive_release(&release_response_bytes)
            .expect("receive RLRE");
        assert_eq!(initiator.state(), AssociationState::Closed);
        assert_eq!(responder.state(), AssociationState::Closed);
    }

    #[test]
    fn rejected_context_mismatch_preserves_state() {
        let requested = oid(&[1, 0, 9506, 2, 3]);
        let received = oid(&[1, 2, 3]);
        let mut initiator = Initiator::new();
        let mut request_bytes = Vec::new();
        initiator
            .send_request(
                AssociateRequest {
                    application_context: &requested,
                    called: None,
                    calling: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &[],
                },
                &mut request_bytes,
            )
            .expect("send AARQ");
        let mut response_bytes = Vec::new();
        encode_associate_response(
            AssociateResponse {
                application_context: &received,
                result: AssociateResult::Accepted,
                diagnostic: AssociateDiagnostic::User(0),
                responding: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut response_bytes,
        )
        .expect("encode AARE");
        assert!(matches!(
            initiator.receive_response(&response_bytes),
            Err(AssociationError::ApplicationContextMismatch { .. })
        ));
        assert_eq!(
            initiator.state(),
            AssociationState::AwaitingAssociateResponse
        );
    }
}
