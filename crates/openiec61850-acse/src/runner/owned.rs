//! Bounded X.227 association runner over the composed X.226 presentation stack.
//!
//! Standard baseline: ITU-T X.227 (04/1995), Amendments 1-2 (1996-1997), and
//! formal ASN.1 module `ACSE-1`. Verification: `OPEN-NORMATIVE`.

use crate::connection::{AssociationError, Initiator, Responder};
use crate::{
    Abort, AbortDiagnostic, AbortSource, AssociateRequest, AssociateResponse, AssociateResult,
    DecodeLimits, External, ReleaseRequest, ReleaseRequestReason, ReleaseResponse,
    ReleaseResponseReason,
};
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_osi::{
    SessionConnectionOptions, SessionReleaseKind, SessionRunnerConfig, TpktStreamLimits,
};
use openiec61850_presentation::runner::{
    PresentationEvent, PresentationPayload, PresentationRunner, PresentationRunnerError,
};
use openiec61850_presentation::{
    ConnectAccept, ConnectRequest, ContextDefinition, ContextResult,
    DecodeLimits as PresentationLimits, PresentationData,
};

/// Owned ACSE association-information value.
#[derive(Clone, Eq, PartialEq)]
pub struct OwnedExternal {
    /// Optional direct reference.
    pub direct_reference: Option<ObjectIdentifier>,
    /// Optional indirect reference.
    pub indirect_reference: Option<i64>,
    /// Complete upper-layer ASN.1 value.
    pub bytes: Vec<u8>,
}

impl core::fmt::Debug for OwnedExternal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnedExternal")
            .field("indirect_reference", &self.indirect_reference)
            .field("encoded_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

use super::{AcsePhase, DataDisposition, data_disposition};
/// Event delivered to the MMS/runtime boundary.
#[derive(Clone, Eq, PartialEq)]
pub enum AcseEvent {
    /// Responder received a structurally and semantically valid AARQ.
    AssociateRequest {
        /// Requested application context.
        application_context: ObjectIdentifier,
        /// Whether ACSE authentication information was supplied.
        authentication_present: bool,
        /// MMS or other upper-layer initialization values.
        user_information: Vec<OwnedExternal>,
        /// Complete bounded AARQ for optional full identity/policy inspection.
        encoded_apdu: Vec<u8>,
    },
    /// Initiator received and validated AARE.
    AssociateResponse {
        /// Acceptance or rejection result.
        result: AssociateResult,
        /// Whether authentication response information was supplied.
        authentication_present: bool,
        /// MMS or other upper-layer response values.
        user_information: Vec<OwnedExternal>,
        /// Complete bounded AARE.
        encoded_apdu: Vec<u8>,
    },
    /// One associated upper-layer PDU (normally MMS).
    Data(Vec<u8>),
    /// Responder received RLRQ and awaits an application decision.
    ReleaseRequested {
        /// Optional release reason.
        reason: Option<ReleaseRequestReason>,
        /// Owned upper-layer release information.
        user_information: Vec<OwnedExternal>,
    },
    /// Initiator received RLRE.
    Released {
        /// Optional response reason.
        reason: Option<ReleaseResponseReason>,
        /// Owned upper-layer release information.
        user_information: Vec<OwnedExternal>,
    },
    /// Peer aborted the association.
    Aborted {
        /// Abort source.
        source: AbortSource,
        /// Optional diagnostic.
        diagnostic: Option<AbortDiagnostic>,
        /// Owned upper-layer abort information.
        user_information: Vec<OwnedExternal>,
    },
}

impl fmt::Debug for AcseEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssociateRequest {
                application_context,
                authentication_present,
                user_information,
                encoded_apdu,
            } => f
                .debug_struct("AssociateRequest")
                .field("application_context", application_context)
                .field("authentication_present", authentication_present)
                .field("user_information_count", &user_information.len())
                .field("encoded_len", &encoded_apdu.len())
                .finish_non_exhaustive(),
            Self::AssociateResponse {
                result,
                authentication_present,
                user_information,
                encoded_apdu,
            } => f
                .debug_struct("AssociateResponse")
                .field("result", result)
                .field("authentication_present", authentication_present)
                .field("user_information_count", &user_information.len())
                .field("encoded_len", &encoded_apdu.len())
                .finish_non_exhaustive(),
            Self::Data(bytes) => f
                .debug_struct("Data")
                .field("encoded_len", &bytes.len())
                .finish(),
            Self::ReleaseRequested {
                reason,
                user_information,
            } => f
                .debug_struct("ReleaseRequested")
                .field("reason", reason)
                .field("user_information_count", &user_information.len())
                .finish_non_exhaustive(),
            Self::Released {
                reason,
                user_information,
            } => f
                .debug_struct("Released")
                .field("reason", reason)
                .field("user_information_count", &user_information.len())
                .finish_non_exhaustive(),
            Self::Aborted {
                source,
                diagnostic,
                user_information,
            } => f
                .debug_struct("Aborted")
                .field("source", source)
                .field("diagnostic", diagnostic)
                .field("user_information_count", &user_information.len())
                .finish_non_exhaustive(),
        }
    }
}

/// ACSE composition failure.
#[derive(Debug, Eq, PartialEq)]
pub enum AcseRunnerError<E> {
    /// Lower presentation runner failed.
    Presentation(PresentationRunnerError<E>),
    /// ACSE state, codec, or negotiation failed.
    Association(AssociationError),
    /// Operation is invalid in the current phase.
    UnexpectedPhase {
        /// Actual phase.
        actual: AcsePhase,
    },
    /// Presentation context or event did not match the configured ACSE context.
    UnexpectedPresentation,
}

impl<E: Display> Display for AcseRunnerError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Presentation(error) => write!(formatter, "ACSE presentation error: {error}"),
            Self::Association(error) => write!(formatter, "ACSE association error: {error}"),
            Self::UnexpectedPhase { actual } => {
                write!(formatter, "ACSE operation is invalid in phase {actual:?}")
            }
            Self::UnexpectedPresentation => {
                formatter.write_str("unexpected presentation context or event for ACSE")
            }
        }
    }
}

impl<E: Error + 'static> Error for AcseRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Presentation(error) => Some(error),
            Self::Association(error) => Some(error),
            _ => None,
        }
    }
}

enum Association {
    Initiator(Initiator),
    Responder(Responder),
}

/// Composed bounded TPKT/COTP/Session/Presentation/ACSE runner.
pub struct AcseRunner {
    presentation: PresentationRunner,
    association: Association,
    phase: AcsePhase,
    acse_context_identifier: i64,
    data_context_identifier: i64,
}

impl AcseRunner {
    /// Creates an initiator and embeds encoded AARQ in Presentation CP.
    ///
    /// # Errors
    ///
    /// Returns ACSE encoding or lower-runner configuration failures.
    #[allow(
        clippy::too_many_arguments,
        reason = "each OSI layer has independent limits and negotiation inputs"
    )]
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        session_connect: SessionConnectionOptions<'_>,
        presentation_limits: PresentationLimits,
        calling_selector: Option<&[u8]>,
        called_selector: Option<&[u8]>,
        contexts: &[ContextDefinition],
        acse_context_identifier: i64,
        data_context_identifier: i64,
        acse_limits: DecodeLimits,
        request: AssociateRequest<'_>,
    ) -> Result<Self, AcseRunnerError<E>> {
        let mut association = Initiator::with_limits(acse_limits);
        let mut aarq = Vec::new();
        association
            .send_request(request, &mut aarq)
            .map_err(AcseRunnerError::Association)?;
        let presentation = PresentationRunner::initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            session_connect,
            presentation_limits,
            ConnectRequest {
                calling_selector,
                called_selector,
                contexts,
                user_data: Some(PresentationData {
                    context_identifier: acse_context_identifier,
                    single_asn1_type: &aarq,
                }),
            },
        )
        .map_err(AcseRunnerError::Presentation)?;
        Ok(Self {
            presentation,
            association: Association::Initiator(association),
            phase: AcsePhase::Presentation,
            acse_context_identifier,
            data_context_identifier,
        })
    }

    /// Creates a responding endpoint.
    ///
    /// # Errors
    ///
    /// Returns lower-runner configuration failures.
    #[allow(
        clippy::too_many_arguments,
        reason = "each OSI layer has independent limits and negotiation inputs"
    )]
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        presentation_limits: PresentationLimits,
        acse_context_identifier: i64,
        data_context_identifier: i64,
        acse_limits: DecodeLimits,
    ) -> Result<Self, AcseRunnerError<E>> {
        let presentation = PresentationRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            presentation_limits,
        )
        .map_err(AcseRunnerError::Presentation)?;
        Ok(Self {
            presentation,
            association: Association::Responder(Responder::with_limits(acse_limits)),
            phase: AcsePhase::Presentation,
            acse_context_identifier,
            data_context_identifier,
        })
    }

    /// Returns the composed phase.
    #[must_use]
    pub const fn phase(&self) -> AcsePhase {
        self.phase
    }

    /// Exposes the lower runner for I/O pumping.
    pub fn presentation_mut(&mut self) -> &mut PresentationRunner {
        &mut self.presentation
    }

    /// Starts lower COTP negotiation.
    ///
    /// # Errors
    ///
    /// Returns lower role, phase, encoding, or capacity failures.
    pub fn begin<E>(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        tpdu_size_exponent: Option<u8>,
    ) -> Result<(), AcseRunnerError<E>> {
        self.presentation
            .begin(calling_tsap, called_tsap, tpdu_size_exponent)
            .map_err(AcseRunnerError::Presentation)
    }

    /// Processes at most one complete lower TPDU and returns one ACSE/MMS event.
    ///
    /// # Errors
    ///
    /// Returns lower, association, context, or ordering failures.
    pub fn process_next<E>(&mut self) -> Result<Option<AcseEvent>, AcseRunnerError<E>> {
        let Some(event) = self
            .presentation
            .process_next()
            .map_err(AcseRunnerError::Presentation)?
        else {
            return Ok(None);
        };
        match event {
            PresentationEvent::ConnectReceived { user_data, .. } => {
                let payload = self.require_context(user_data)?;
                let Association::Responder(association) = &mut self.association else {
                    return Err(AcseRunnerError::UnexpectedPresentation);
                };
                let decoded = association
                    .receive_request(&payload.bytes)
                    .map_err(AcseRunnerError::Association)?;
                self.phase = AcsePhase::AwaitingResponse;
                Ok(Some(AcseEvent::AssociateRequest {
                    application_context: decoded.application_context,
                    authentication_present: decoded.authentication.is_some(),
                    user_information: decoded
                        .user_information
                        .iter()
                        .map(owned_external)
                        .collect(),
                    encoded_apdu: payload.bytes,
                }))
            }
            PresentationEvent::Established { user_data, .. } => {
                let payload = self.require_context(user_data)?;
                let Association::Initiator(association) = &mut self.association else {
                    return Err(AcseRunnerError::UnexpectedPresentation);
                };
                let decoded = association
                    .receive_response(&payload.bytes)
                    .map_err(AcseRunnerError::Association)?;
                self.phase = if decoded.result == AssociateResult::Accepted {
                    AcsePhase::Associated
                } else {
                    AcsePhase::Rejected
                };
                Ok(Some(AcseEvent::AssociateResponse {
                    result: decoded.result,
                    authentication_present: decoded.authentication.is_some(),
                    user_information: decoded
                        .user_information
                        .iter()
                        .map(owned_external)
                        .collect(),
                    encoded_apdu: payload.bytes,
                }))
            }
            PresentationEvent::Aborted(payload) => {
                if payload.context_identifier != self.acse_context_identifier
                    || payload.bytes.first() != Some(&0x64)
                {
                    return Err(AcseRunnerError::UnexpectedPresentation);
                }
                self.process_lifecycle(&payload.bytes)
            }
            PresentationEvent::Release { kind, payload } => {
                self.process_session_release(kind, &payload)
            }
            PresentationEvent::Data(payload) => {
                match data_disposition(
                    self.phase,
                    self.acse_context_identifier,
                    self.data_context_identifier,
                    payload.context_identifier,
                    payload.bytes.first(),
                    self.presentation.session_mut().uses_mms_session_profile(),
                ) {
                    DataDisposition::Data => Ok(Some(AcseEvent::Data(payload.bytes))),
                    DataDisposition::Lifecycle => self.process_lifecycle(&payload.bytes),
                    DataDisposition::Unexpected => Err(AcseRunnerError::UnexpectedPresentation),
                }
            }
        }
    }

    /// Sends AARE inside CPA after the application decides the association response.
    ///
    /// # Errors
    ///
    /// Returns phase, ACSE/presentation validation, encoding, or capacity failures.
    pub fn respond<E>(
        &mut self,
        session_responding_selector: Option<&[u8]>,
        presentation_responding_selector: Option<&[u8]>,
        context_results: &[ContextResult],
        response: AssociateResponse<'_>,
    ) -> Result<(), AcseRunnerError<E>> {
        if self.phase != AcsePhase::AwaitingResponse {
            return Err(AcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Association::Responder(current) = &self.association else {
            return Err(AcseRunnerError::UnexpectedPresentation);
        };
        let mut candidate = current.clone();
        let mut aare = Vec::new();
        candidate
            .send_response(response, &mut aare)
            .map_err(AcseRunnerError::Association)?;
        self.presentation
            .accept_connect(
                session_responding_selector,
                ConnectAccept {
                    responding_selector: presentation_responding_selector,
                    context_results,
                    user_data: Some(PresentationData {
                        context_identifier: self.acse_context_identifier,
                        single_asn1_type: &aare,
                    }),
                },
            )
            .map_err(AcseRunnerError::Presentation)?;
        self.association = Association::Responder(candidate);
        self.phase = if response.result == AssociateResult::Accepted {
            AcsePhase::Associated
        } else {
            AcsePhase::Rejected
        };
        Ok(())
    }

    /// Queues one associated MMS or other upper-layer PDU.
    ///
    /// # Errors
    ///
    /// Returns phase, presentation encoding, segmentation, or capacity failures.
    pub fn queue_data<E>(&mut self, data: &[u8]) -> Result<(), AcseRunnerError<E>> {
        if self.phase != AcsePhase::Associated {
            return Err(AcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        self.presentation
            .queue_data(PresentationData {
                context_identifier: self.data_context_identifier,
                single_asn1_type: data,
            })
            .map_err(AcseRunnerError::Presentation)
    }

    /// Whether a data value of this length fits an empty established transport queue.
    pub fn data_fits_empty_transmit_queue(&self, length: usize) -> bool {
        self.phase == AcsePhase::Associated
            && self
                .presentation
                .data_fits_empty_transmit_queue(self.data_context_identifier, length)
    }

    /// Initiates normal ACSE release by queueing RLRQ on the ACSE presentation context.
    ///
    /// # Errors
    ///
    /// Returns role/phase, ACSE encoding, or lower queueing failures.
    pub fn begin_release<E>(
        &mut self,
        request: ReleaseRequest<'_>,
    ) -> Result<(), AcseRunnerError<E>> {
        if self.phase != AcsePhase::Associated {
            return Err(AcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Association::Initiator(current) = &self.association else {
            return Err(AcseRunnerError::UnexpectedPresentation);
        };
        let mut candidate = current.clone();
        let mut encoded = Vec::new();
        candidate
            .send_release(request, &mut encoded)
            .map_err(AcseRunnerError::Association)?;
        self.queue_acse_release(SessionReleaseKind::Finish, &encoded)?;
        self.association = Association::Initiator(candidate);
        self.phase = AcsePhase::Releasing;
        Ok(())
    }

    /// Answers a received RLRQ by queueing RLRE.
    ///
    /// `NotFinished` resumes the association; every other reason closes it.
    ///
    /// # Errors
    ///
    /// Returns role/phase, ACSE encoding, or lower queueing failures.
    pub fn respond_release<E>(
        &mut self,
        response: ReleaseResponse<'_>,
    ) -> Result<(), AcseRunnerError<E>> {
        if self.phase != AcsePhase::Releasing {
            return Err(AcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Association::Responder(current) = &self.association else {
            return Err(AcseRunnerError::UnexpectedPresentation);
        };
        let mut candidate = current.clone();
        let mut encoded = Vec::new();
        candidate
            .send_release(response, &mut encoded)
            .map_err(AcseRunnerError::Association)?;
        let kind = if response.reason == Some(ReleaseResponseReason::NotFinished) {
            SessionReleaseKind::NotFinished
        } else {
            SessionReleaseKind::Disconnect
        };
        self.queue_acse_release(kind, &encoded)?;
        self.association = Association::Responder(candidate);
        self.phase = if response.reason == Some(ReleaseResponseReason::NotFinished) {
            AcsePhase::Associated
        } else {
            AcsePhase::Closed
        };
        Ok(())
    }

    /// Queues ABRT and terminates the association after successful lower queueing.
    ///
    /// # Errors
    ///
    /// Returns ACSE state/encoding or lower queueing failures.
    pub fn abort<E>(&mut self, abort: Abort<'_>) -> Result<(), AcseRunnerError<E>> {
        let (candidate, encoded) = match &self.association {
            Association::Initiator(current) => {
                let mut candidate = current.clone();
                let mut encoded = Vec::new();
                candidate
                    .send_abort(abort, &mut encoded)
                    .map_err(AcseRunnerError::Association)?;
                (Association::Initiator(candidate), encoded)
            }
            Association::Responder(current) => {
                let mut candidate = current.clone();
                let mut encoded = Vec::new();
                candidate
                    .send_abort(abort, &mut encoded)
                    .map_err(AcseRunnerError::Association)?;
                (Association::Responder(candidate), encoded)
            }
        };
        self.presentation
            .queue_abort(PresentationData {
                context_identifier: self.acse_context_identifier,
                single_asn1_type: &encoded,
            })
            .map_err(AcseRunnerError::Presentation)?;
        self.association = candidate;
        self.phase = AcsePhase::Aborted;
        Ok(())
    }

    fn process_session_release<E>(
        &mut self,
        kind: SessionReleaseKind,
        payload: &PresentationPayload,
    ) -> Result<Option<AcseEvent>, AcseRunnerError<E>> {
        if payload.context_identifier != self.acse_context_identifier {
            return Err(AcseRunnerError::UnexpectedPresentation);
        }
        let expected = if kind == SessionReleaseKind::Finish {
            0x62
        } else {
            0x63
        };
        if payload.bytes.first() != Some(&expected) {
            return Err(AcseRunnerError::UnexpectedPresentation);
        }
        if kind != SessionReleaseKind::Finish {
            let Association::Initiator(current) = &self.association else {
                return Err(AcseRunnerError::UnexpectedPresentation);
            };
            // Validate carrier/reason consistency against a candidate first, using
            // exactly the association's configured limits and state checks.
            let mut candidate = current.clone();
            let decoded = candidate
                .receive_release(&payload.bytes)
                .map_err(AcseRunnerError::Association)?;
            if (decoded.reason == Some(ReleaseResponseReason::NotFinished))
                != (kind == SessionReleaseKind::NotFinished)
            {
                return Err(AcseRunnerError::UnexpectedPresentation);
            }
        }
        self.process_lifecycle(&payload.bytes)
    }
    fn process_lifecycle<E>(
        &mut self,
        encoded: &[u8],
    ) -> Result<Option<AcseEvent>, AcseRunnerError<E>> {
        match encoded.first() {
            Some(0x62) => {
                let Association::Responder(association) = &mut self.association else {
                    return Err(AcseRunnerError::UnexpectedPresentation);
                };
                let decoded = association
                    .receive_release(encoded)
                    .map_err(AcseRunnerError::Association)?;
                self.phase = AcsePhase::Releasing;
                Ok(Some(AcseEvent::ReleaseRequested {
                    reason: decoded.reason,
                    user_information: decoded
                        .user_information
                        .iter()
                        .map(owned_external)
                        .collect(),
                }))
            }
            Some(0x63) => {
                let Association::Initiator(association) = &mut self.association else {
                    return Err(AcseRunnerError::UnexpectedPresentation);
                };
                let decoded = association
                    .receive_release(encoded)
                    .map_err(AcseRunnerError::Association)?;
                self.phase = if decoded.reason == Some(ReleaseResponseReason::NotFinished) {
                    AcsePhase::Associated
                } else {
                    AcsePhase::Closed
                };
                Ok(Some(AcseEvent::Released {
                    reason: decoded.reason,
                    user_information: decoded
                        .user_information
                        .iter()
                        .map(owned_external)
                        .collect(),
                }))
            }
            Some(0x64) => {
                let decoded = match &mut self.association {
                    Association::Initiator(association) => association.receive_abort(encoded),
                    Association::Responder(association) => association.receive_abort(encoded),
                }
                .map_err(AcseRunnerError::Association)?;
                self.phase = AcsePhase::Aborted;
                Ok(Some(AcseEvent::Aborted {
                    source: decoded.source,
                    diagnostic: decoded.diagnostic,
                    user_information: decoded
                        .user_information
                        .iter()
                        .map(owned_external)
                        .collect(),
                }))
            }
            _ => Err(AcseRunnerError::UnexpectedPresentation),
        }
    }

    fn queue_acse_release<E>(
        &mut self,
        kind: SessionReleaseKind,
        data: &[u8],
    ) -> Result<(), AcseRunnerError<E>> {
        if self.presentation.session_mut().uses_mms_session_profile() {
            self.presentation
                .queue_release(
                    kind,
                    PresentationData {
                        context_identifier: self.acse_context_identifier,
                        single_asn1_type: data,
                    },
                )
                .map_err(AcseRunnerError::Presentation)
        } else {
            self.queue_acse_data(data)
        }
    }
    fn queue_acse_data<E>(&mut self, data: &[u8]) -> Result<(), AcseRunnerError<E>> {
        self.presentation
            .queue_data(PresentationData {
                context_identifier: self.acse_context_identifier,
                single_asn1_type: data,
            })
            .map_err(AcseRunnerError::Presentation)
    }

    fn require_context<E>(
        &self,
        payload: Option<PresentationPayload>,
    ) -> Result<PresentationPayload, AcseRunnerError<E>> {
        payload
            .filter(|value| value.context_identifier == self.acse_context_identifier)
            .ok_or(AcseRunnerError::UnexpectedPresentation)
    }
}

fn owned_external(value: &External<'_>) -> OwnedExternal {
    OwnedExternal {
        direct_reference: value.direct_reference.clone(),
        indirect_reference: value.indirect_reference,
        bytes: value.single_asn1_type.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AssociateDiagnostic, AssociateResult};
    use core::convert::Infallible;
    use openiec61850_osi::{TpktReceiveStatus, TpktTransmitStatus};
    use openiec61850_platform::{
        ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
    };
    use openiec61850_presentation::ContextResultKind;
    use openiec61850_presentation::runner::PresentationPhase;

    struct Clock;

    impl openiec61850_platform::MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            1
        }
    }

    #[derive(Default)]
    struct Wire {
        bytes: Vec<u8>,
        offset: usize,
        chunk: usize,
    }

    impl ByteStream for Wire {
        type Error = Infallible;
        fn peer_metadata(&self) -> PeerMetadata {
            PeerMetadata {
                local_address: None,
                remote_address: None,
            }
        }
        fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
            if self.offset == self.bytes.len() {
                return Ok(ReceiveStatus::WouldBlock);
            }
            let length = output
                .len()
                .min(self.chunk)
                .min(self.bytes.len() - self.offset);
            output[..length].copy_from_slice(&self.bytes[self.offset..self.offset + length]);
            self.offset += length;
            Ok(ReceiveStatus::Data(length))
        }
        fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
            let length = input.len().min(self.chunk);
            self.bytes.extend_from_slice(&input[..length]);
            Ok(TransmitStatus::Data(length))
        }
        fn shutdown_write(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn context() -> OperationContext<'static> {
        static CLOCK: Clock = Clock;
        static CANCEL: NeverCancel = NeverCancel;
        OperationContext::new(100, &CLOCK, &CANCEL)
    }

    fn drain(sender: &mut AcseRunner, chunk: usize) -> Wire {
        let mut wire = Wire {
            chunk,
            ..Wire::default()
        };
        loop {
            match sender
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .framing_mut()
                .pump_transmit(&mut wire, context())
                .expect("transmit")
            {
                TpktTransmitStatus::Progress => {}
                TpktTransmitStatus::Idle => break,
                TpktTransmitStatus::WouldBlock => panic!("test wire never blocks"),
            }
        }
        wire
    }

    fn consume(receiver: &mut AcseRunner, wire: &mut Wire) -> Option<AcseEvent> {
        loop {
            if let Some(event) = receiver.process_next::<Infallible>().expect("process") {
                return Some(event);
            }
            if receiver
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .framing_mut()
                .pump_receive(wire, context())
                .expect("receive")
                == TpktReceiveStatus::WouldBlock
            {
                return None;
            }
        }
    }

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("OID")
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered end-to-end scenario proves all five layer transitions and distinct context IDs"
    )]
    fn establishes_association_and_transfers_mms_on_distinct_context() {
        let acse_syntax = oid(&[2, 2, 1, 0, 1]);
        let mms_syntax = oid(&[1, 0, 9506, 2, 1]);
        let transfer = oid(&[2, 1, 1]);
        let contexts = [
            ContextDefinition {
                identifier: 1,
                abstract_syntax: acse_syntax,
                transfer_syntaxes: vec![transfer.clone()],
            },
            ContextDefinition {
                identifier: 3,
                abstract_syntax: mms_syntax,
                transfer_syntaxes: vec![transfer.clone()],
            },
        ];
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        let initiate = [0xa8, 0x00];
        let request_information = [External {
            direct_reference: None,
            indirect_reference: Some(3),
            single_asn1_type: &initiate,
        }];
        let request = AssociateRequest {
            application_context: &application_context,
            called: None,
            calling: None,
            authentication: None,
            application_context_names: &[],
            implementation_information: None,
            user_information: &request_information,
        };
        let framing = TpktStreamLimits {
            maximum_packet_len: 1_024,
            maximum_pending_transmit: 8_192,
        };
        let session = SessionRunnerConfig {
            maximum_ssdu_len: 4_096,
            maximum_segment_payload: 128,
            ..SessionRunnerConfig::default()
        };
        let session_connect = SessionConnectionOptions {
            version: 2,
            session_requirements: Some(2),
            ..SessionConnectionOptions::default()
        };
        let presentation_limits = PresentationLimits {
            max_pdu_size: 4_096,
            ..PresentationLimits::default()
        };
        let mut client = AcseRunner::initiator::<Infallible>(
            0x1111,
            framing,
            4_096,
            session,
            session_connect,
            presentation_limits,
            None,
            None,
            &contexts,
            1,
            3,
            DecodeLimits::default(),
            request,
        )
        .expect("client");
        let mut server = AcseRunner::responder::<Infallible>(
            0x2222,
            framing,
            4_096,
            session,
            presentation_limits,
            1,
            3,
            DecodeLimits::default(),
        )
        .expect("server");
        client
            .begin::<Infallible>(None, None, Some(8))
            .expect("begin");

        for chunk in [2, 3] {
            let mut wire = if chunk == 2 {
                drain(&mut client, chunk)
            } else {
                drain(&mut server, chunk)
            };
            let event = if chunk == 2 {
                consume(&mut server, &mut wire)
            } else {
                consume(&mut client, &mut wire)
            };
            assert_eq!(event, None);
        }
        let mut aarq_wire = drain(&mut client, 5);
        let Some(AcseEvent::AssociateRequest {
            application_context: received,
            user_information,
            ..
        }) = consume(&mut server, &mut aarq_wire)
        else {
            panic!("expected AARQ");
        };
        assert_eq!(received, application_context);
        assert_eq!(user_information[0].bytes, initiate);

        let results = [
            ContextResult {
                result: ContextResultKind::Acceptance,
                transfer_syntax: Some(transfer.clone()),
                provider_reason: None,
            },
            ContextResult {
                result: ContextResultKind::Acceptance,
                transfer_syntax: Some(transfer),
                provider_reason: None,
            },
        ];
        let initiate_response = [0xa9, 0x00];
        let response_information = [External {
            direct_reference: None,
            indirect_reference: Some(3),
            single_asn1_type: &initiate_response,
        }];
        server
            .respond::<Infallible>(
                None,
                None,
                &results,
                AssociateResponse {
                    application_context: &application_context,
                    result: AssociateResult::Accepted,
                    diagnostic: AssociateDiagnostic::User(0),
                    responding: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &response_information,
                },
            )
            .expect("respond");
        let mut response_wire = drain(&mut server, 7);
        assert!(matches!(
            consume(&mut client, &mut response_wire),
            Some(AcseEvent::AssociateResponse {
                result: AssociateResult::Accepted,
                ..
            })
        ));
        assert_eq!(client.phase(), AcsePhase::Associated);
        assert_eq!(server.phase(), AcsePhase::Associated);
        assert_eq!(
            client.presentation_mut().phase(),
            PresentationPhase::Established
        );

        let mms = [0xa0, 0x03, 0x02, 0x01, 0x01];
        client.queue_data::<Infallible>(&mms).expect("MMS data");
        let mut data_wire = drain(&mut client, usize::MAX);
        assert_eq!(
            consume(&mut server, &mut data_wire),
            Some(AcseEvent::Data(mms.to_vec()))
        );

        // Full lower FIFO must not commit any layer's terminal state.
        while client
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .queue_payload::<Infallible>(&[2, 0xf0, 0x80])
            .is_ok()
        {}
        assert!(
            client
                .abort::<Infallible>(Abort {
                    source: AbortSource::User,
                    diagnostic: None,
                    user_information: &[],
                })
                .is_err()
        );
        assert_eq!(client.phase(), AcsePhase::Associated);
        assert_eq!(
            client.presentation_mut().phase(),
            PresentationPhase::Established
        );
        drop(drain(&mut client, usize::MAX));

        client
            .abort::<Infallible>(Abort {
                source: AbortSource::User,
                diagnostic: Some(AbortDiagnostic::ProtocolError),
                user_information: &[],
            })
            .expect("abort");
        let mut abort_wire = drain(&mut client, 4);
        assert!(matches!(
            consume(&mut server, &mut abort_wire),
            Some(AcseEvent::Aborted {
                source: AbortSource::User,
                diagnostic: Some(AbortDiagnostic::ProtocolError),
                ..
            })
        ));
        assert_eq!(client.phase(), AcsePhase::Aborted);
        assert_eq!(server.phase(), AcsePhase::Aborted);
    }
}
