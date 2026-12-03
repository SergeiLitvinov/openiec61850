//! Bounded X.226 presentation runner over the composed X.225 session runner.
//!
//! Standard baseline: ITU-T X.226 (07/1994), Amendments 1-2 (1997), and
//! Corrigendum 1 (07/2015); formal ASN.1 module `ISO8823-PRESENTATION`.
//! Verification: `OPEN-NORMATIVE`.

#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
#[path = "abort.rs"]
mod abort;
use super::PresentationPhase;

use crate::connection::{ConnectionError, Initiator, Responder};
use crate::{
    ConnectAccept, ConnectRequest, ContextDefinition, ContextResult, DecodeLimits,
    PresentationData, PresentationError, decode_presentation_data_with_limits,
    encode_presentation_data,
};
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_osi::{
    SessionConnectionOptions, SessionEvent, SessionRunner, SessionRunnerConfig, SessionRunnerError,
    TpktStreamLimits,
};

/// Owned upper-layer payload associated with a presentation context.
#[derive(Clone, Eq, PartialEq)]
pub struct PresentationPayload {
    /// Negotiated presentation context identifier.
    pub context_identifier: i64,
    /// Complete encoded upper-layer ASN.1 value.
    pub bytes: Vec<u8>,
}

impl core::fmt::Debug for PresentationPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PresentationPayload")
            .field("context_identifier", &self.context_identifier)
            .field("encoded_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Event delivered to an ACSE or application adapter.
#[derive(Clone, Eq, PartialEq)]
pub enum PresentationEvent {
    /// Responder received CP and exposes the offered contexts and optional ACSE request.
    ConnectReceived {
        /// Calling selector, when present.
        calling_selector: Option<Vec<u8>>,
        /// Called selector, when present.
        called_selector: Option<Vec<u8>>,
        /// Proposed presentation contexts.
        contexts: Vec<ContextDefinition>,
        /// Initial ACSE request, when present.
        user_data: Option<PresentationPayload>,
    },
    /// CPA was accepted by the initiator.
    Established {
        /// Responding selector, when present.
        responding_selector: Option<Vec<u8>>,
        /// Negotiation results in CP order.
        context_results: Vec<ContextResult>,
        /// Initial ACSE response, when present.
        user_data: Option<PresentationPayload>,
    },
    /// Validated ARU payload received in a Session user Abort carrier.
    Aborted(PresentationPayload),
    /// One presentation DATA value.
    Data(PresentationPayload),
    /// Presentation payload carried by a Session release SPDU.
    Release {
        /// Release carrier type.
        kind: openiec61850_osi::SessionReleaseKind,
        /// Bounded decoded context and ASN.1 value.
        payload: PresentationPayload,
    },
}

impl fmt::Debug for PresentationEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectReceived {
                contexts,
                user_data,
                ..
            } => f
                .debug_struct("ConnectReceived")
                .field("context_count", &contexts.len())
                .field("user_data", user_data)
                .finish_non_exhaustive(),
            Self::Established {
                context_results,
                user_data,
                ..
            } => f
                .debug_struct("Established")
                .field("context_count", &context_results.len())
                .field("user_data", user_data)
                .finish_non_exhaustive(),
            Self::Aborted(payload) => f.debug_tuple("Aborted").field(payload).finish(),
            Self::Data(payload) => f.debug_tuple("Data").field(payload).finish(),
            Self::Release { kind, payload } => f
                .debug_struct("Release")
                .field("kind", kind)
                .field("payload", payload)
                .finish(),
        }
    }
}

/// Presentation composition failure.
#[derive(Debug, Eq, PartialEq)]
pub enum PresentationRunnerError<E> {
    /// Lower session runner failed.
    Session(SessionRunnerError<E>),
    /// Presentation state or negotiation failed.
    Connection(ConnectionError),
    /// Presentation DATA encoding or decoding failed.
    Presentation(PresentationError),
    /// Operation is invalid in the current composed phase.
    UnexpectedPhase {
        /// Actual phase.
        actual: PresentationPhase,
    },
    /// Lower event did not match the expected presentation phase.
    UnexpectedEvent,
}

impl<E: Display> Display for PresentationRunnerError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => write!(formatter, "presentation session error: {error}"),
            Self::Connection(error) => write!(formatter, "presentation connection error: {error}"),
            Self::Presentation(error) => write!(formatter, "presentation data error: {error}"),
            Self::UnexpectedPhase { actual } => {
                write!(
                    formatter,
                    "presentation operation is invalid in phase {actual:?}"
                )
            }
            Self::UnexpectedEvent => formatter.write_str("unexpected lower presentation event"),
        }
    }
}

impl<E: Error + 'static> Error for PresentationRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Session(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Presentation(error) => Some(error),
            _ => None,
        }
    }
}

enum Negotiation {
    Initiator(Initiator),
    Responder(Responder),
}

/// Composed bounded TPKT/COTP/Session/Presentation runner.
pub struct PresentationRunner {
    session: SessionRunner,
    negotiation: Negotiation,
    phase: PresentationPhase,
    limits: DecodeLimits,
}

impl PresentationRunner {
    /// Creates an initiator and embeds its encoded CP in Session CONNECT.
    ///
    /// # Errors
    ///
    /// Returns CP validation/encoding or lower-runner configuration failures.
    #[allow(
        clippy::too_many_arguments,
        reason = "transport, session, and presentation limits are independent deployment inputs"
    )]
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        session_connect: SessionConnectionOptions<'_>,
        presentation_limits: DecodeLimits,
        request: ConnectRequest<'_>,
    ) -> Result<Self, PresentationRunnerError<E>> {
        let mut negotiation = Initiator::with_limits(presentation_limits);
        let mut cp = Vec::new();
        negotiation
            .send_request(request, &mut cp)
            .map_err(PresentationRunnerError::Connection)?;
        let composed_connect = SessionConnectionOptions {
            protocol_options: session_connect.protocol_options,
            version: session_connect.version,
            session_requirements: session_connect.session_requirements,
            calling_selector: session_connect.calling_selector,
            called_selector: session_connect.called_selector,
            user_data: Some(&cp),
        };
        let session = SessionRunner::initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            composed_connect,
        )
        .map_err(PresentationRunnerError::Session)?;
        Ok(Self {
            session,
            negotiation: Negotiation::Initiator(negotiation),
            phase: PresentationPhase::Session,
            limits: presentation_limits,
        })
    }

    /// Creates a responding endpoint.
    ///
    /// # Errors
    ///
    /// Returns lower-runner configuration failures.
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        presentation_limits: DecodeLimits,
    ) -> Result<Self, PresentationRunnerError<E>> {
        let session = SessionRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
        )
        .map_err(PresentationRunnerError::Session)?;
        Ok(Self {
            session,
            negotiation: Negotiation::Responder(Responder::with_limits(presentation_limits)),
            phase: PresentationPhase::Session,
            limits: presentation_limits,
        })
    }

    /// Returns the composed phase.
    #[must_use]
    pub const fn phase(&self) -> PresentationPhase {
        self.phase
    }

    /// Exposes the lower runner for I/O pumping.
    pub fn session_mut(&mut self) -> &mut SessionRunner {
        &mut self.session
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
    ) -> Result<(), PresentationRunnerError<E>> {
        self.session
            .begin(calling_tsap, called_tsap, tpdu_size_exponent)
            .map_err(PresentationRunnerError::Session)
    }

    /// Processes at most one complete lower TPDU and returns one presentation event.
    ///
    /// # Errors
    ///
    /// Returns lower, presentation framing, negotiation, or order failures.
    pub fn process_next<E>(
        &mut self,
    ) -> Result<Option<PresentationEvent>, PresentationRunnerError<E>> {
        let Some(event) = self
            .session
            .process_next()
            .map_err(PresentationRunnerError::Session)?
        else {
            return Ok(None);
        };
        match event {
            SessionEvent::TransportEstablished(_) => Ok(None),
            SessionEvent::ConnectReceived { user_data } => {
                let cp = user_data.ok_or(PresentationRunnerError::UnexpectedEvent)?;
                let Negotiation::Responder(negotiation) = &mut self.negotiation else {
                    return Err(PresentationRunnerError::UnexpectedEvent);
                };
                let request = negotiation
                    .receive_request(&cp)
                    .map_err(PresentationRunnerError::Connection)?;
                self.phase = PresentationPhase::AwaitingResponse;
                Ok(Some(PresentationEvent::ConnectReceived {
                    calling_selector: request.calling_selector.map(<[u8]>::to_vec),
                    called_selector: request.called_selector.map(<[u8]>::to_vec),
                    contexts: request.contexts,
                    user_data: request.user_data.map(owned_payload),
                }))
            }
            SessionEvent::Established { user_data, .. } => {
                let cpa = user_data.ok_or(PresentationRunnerError::UnexpectedEvent)?;
                let Negotiation::Initiator(negotiation) = &mut self.negotiation else {
                    return Err(PresentationRunnerError::UnexpectedEvent);
                };
                let accept = negotiation
                    .receive_accept(&cpa)
                    .map_err(PresentationRunnerError::Connection)?;
                self.phase = PresentationPhase::Established;
                Ok(Some(PresentationEvent::Established {
                    responding_selector: accept.responding_selector.map(<[u8]>::to_vec),
                    context_results: accept.context_results,
                    user_data: accept.user_data.map(owned_payload),
                }))
            }
            SessionEvent::Aborted(data) => self.receive_abort(&data),
            SessionEvent::Release { kind, data } => {
                if self.phase != PresentationPhase::Established {
                    return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
                }
                let decoded = decode_presentation_data_with_limits(&data, self.limits)
                    .map_err(PresentationRunnerError::Presentation)?;
                Ok(Some(PresentationEvent::Release {
                    kind,
                    payload: owned_payload(decoded),
                }))
            }
            SessionEvent::Data(data) => {
                if self.phase != PresentationPhase::Established {
                    return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
                }
                let decoded = decode_presentation_data_with_limits(&data, self.limits)
                    .map_err(PresentationRunnerError::Presentation)?;
                Ok(Some(PresentationEvent::Data(owned_payload(decoded))))
            }
        }
    }

    /// Sends CPA inside Session ACCEPT after the upper layer decides the response.
    ///
    /// State changes only after the full lower response is queued successfully.
    ///
    /// # Errors
    ///
    /// Returns phase, presentation negotiation/encoding, or lower-capacity failures.
    pub fn accept_connect<E>(
        &mut self,
        session_responding_selector: Option<&[u8]>,
        accept: ConnectAccept<'_>,
    ) -> Result<(), PresentationRunnerError<E>> {
        if self.phase != PresentationPhase::AwaitingResponse {
            return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Negotiation::Responder(current) = &self.negotiation else {
            return Err(PresentationRunnerError::UnexpectedEvent);
        };
        let mut candidate = current.clone();
        let mut cpa = Vec::new();
        candidate
            .send_accept(accept, &mut cpa)
            .map_err(PresentationRunnerError::Connection)?;
        self.session
            .accept_connect(session_responding_selector, Some(&cpa))
            .map_err(PresentationRunnerError::Session)?;
        self.negotiation = Negotiation::Responder(candidate);
        self.phase = PresentationPhase::Established;
        Ok(())
    }

    /// Queue a presentation value inside a checked Session release carrier.
    ///
    /// # Errors
    /// Returns phase, encoding, release-order or lower-capacity errors.
    pub fn queue_release<E>(
        &mut self,
        kind: openiec61850_osi::SessionReleaseKind,
        data: PresentationData<'_>,
    ) -> Result<(), PresentationRunnerError<E>> {
        if self.phase != PresentationPhase::Established {
            return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let mut encoded = Vec::new();
        encode_presentation_data(data, &mut encoded)
            .map_err(PresentationRunnerError::Presentation)?;
        decode_presentation_data_with_limits(&encoded, self.limits)
            .map_err(PresentationRunnerError::Presentation)?;
        self.session
            .queue_release(kind, &encoded)
            .map_err(PresentationRunnerError::Session)
    }
    /// Whether one encoded upper value fits the Presentation and empty transport queues.
    pub fn data_fits_empty_transmit_queue(&self, context: i64, length: usize) -> bool {
        self.phase == PresentationPhase::Established
            && self.limits.max_pdvs != 0
            && crate::borrowed::single_data_length(context, length).is_ok_and(|length| {
                length <= self.limits.max_pdu_size
                    && self
                        .session
                        .check_empty_transmit_queue::<core::convert::Infallible>(length)
                        .is_ok()
            })
    }

    /// Queues one upper-layer ASN.1 value as presentation DATA.
    ///
    /// # Errors
    ///
    /// Returns phase, presentation encoding, segmentation, or lower-capacity failures.
    pub fn queue_data<E>(
        &mut self,
        data: PresentationData<'_>,
    ) -> Result<(), PresentationRunnerError<E>> {
        if self.phase != PresentationPhase::Established {
            return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let mut encoded = Vec::new();
        encode_presentation_data(data, &mut encoded)
            .map_err(PresentationRunnerError::Presentation)?;
        decode_presentation_data_with_limits(&encoded, self.limits)
            .map_err(PresentationRunnerError::Presentation)?;
        self.session
            .queue_ssdu(&encoded)
            .map_err(PresentationRunnerError::Session)
    }
}

fn owned_payload(data: PresentationData<'_>) -> PresentationPayload {
    PresentationPayload {
        context_identifier: data.context_identifier,
        bytes: data.single_asn1_type.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContextResultKind, PresentationData};
    use core::convert::Infallible;
    use openiec61850_ber::ObjectIdentifier;
    use openiec61850_osi::{TpktReceiveStatus, TpktTransmitStatus};
    use openiec61850_platform::{
        ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
    };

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

    fn framing_limits() -> TpktStreamLimits {
        TpktStreamLimits {
            maximum_packet_len: 512,
            maximum_pending_transmit: 4_096,
        }
    }

    fn drain(sender: &mut PresentationRunner, chunk: usize) -> Wire {
        let mut wire = Wire {
            chunk,
            ..Wire::default()
        };
        loop {
            match sender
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

    fn consume(receiver: &mut PresentationRunner, wire: &mut Wire) -> Option<PresentationEvent> {
        loop {
            if let Some(event) = receiver
                .process_next::<Infallible>()
                .expect("process event")
            {
                return Some(event);
            }
            if receiver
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
        ObjectIdentifier::new(arcs.to_vec()).expect("test OID")
    }

    fn pair<'a>(
        contexts: &'a [ContextDefinition],
        request_payload: &'a [u8],
    ) -> (PresentationRunner, PresentationRunner) {
        let request = ConnectRequest {
            calling_selector: Some(&[0, 0, 0, 1]),
            called_selector: Some(&[0, 0, 0, 1]),
            contexts,
            user_data: Some(PresentationData {
                context_identifier: 3,
                single_asn1_type: request_payload,
            }),
        };
        let session_connect = SessionConnectionOptions {
            protocol_options: 0,
            version: 2,
            session_requirements: Some(2),
            calling_selector: Some(&[0, 1]),
            called_selector: Some(&[0, 1]),
            user_data: None,
        };
        let session_config = SessionRunnerConfig {
            maximum_ssdu_len: 1_024,
            maximum_segment_payload: 64,
            ..SessionRunnerConfig::default()
        };
        let limits = DecodeLimits {
            max_pdu_size: 1_024,
            ..DecodeLimits::default()
        };
        let client = PresentationRunner::initiator::<Infallible>(
            0x1111,
            framing_limits(),
            2_048,
            session_config,
            session_connect,
            limits,
            request,
        )
        .expect("client");
        let server = PresentationRunner::responder::<Infallible>(
            0x2222,
            framing_limits(),
            2_048,
            session_config,
            limits,
        )
        .expect("server");
        (client, server)
    }

    #[test]
    fn negotiates_context_and_transfers_acse_payload_over_fragmented_stack() {
        let contexts = [ContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: vec![oid(&[2, 1, 1])],
        }];
        let request_payload = [0x60, 0x00];
        let (mut client, mut server) = pair(&contexts, &request_payload);
        client
            .begin::<Infallible>(Some(&[1, 0]), Some(&[1, 2]), Some(7))
            .expect("begin");

        let mut cr = drain(&mut client, 2);
        assert_eq!(consume(&mut server, &mut cr), None);
        let mut cc = drain(&mut server, 3);
        assert_eq!(consume(&mut client, &mut cc), None);
        let mut cp = drain(&mut client, 5);
        let event = consume(&mut server, &mut cp).expect("CP");
        let summary = alloc::format!("{event:#?}");
        assert!(summary.contains("encoded_len: 2"));
        assert!(!summary.contains("bytes:"));
        assert!(!summary.contains("calling_selector:"));
        let PresentationEvent::ConnectReceived {
            contexts: offered,
            user_data: Some(upper_request),
            ..
        } = event
        else {
            panic!("expected CP");
        };
        assert_eq!(offered, contexts);
        assert_eq!(upper_request.bytes, request_payload);

        let results = [ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(oid(&[2, 1, 1])),
            provider_reason: None,
        }];
        let response_payload = [0x61, 0x00];
        server
            .accept_connect::<Infallible>(
                Some(&[0, 1]),
                ConnectAccept {
                    responding_selector: Some(&[0, 0, 0, 1]),
                    context_results: &results,
                    user_data: Some(PresentationData {
                        context_identifier: 3,
                        single_asn1_type: &response_payload,
                    }),
                },
            )
            .expect("accept CP");
        let mut cpa = drain(&mut server, 7);
        let Some(PresentationEvent::Established {
            user_data: Some(upper_response),
            ..
        }) = consume(&mut client, &mut cpa)
        else {
            panic!("expected CPA");
        };
        assert_eq!(upper_response.bytes, response_payload);
        assert_eq!(client.phase(), PresentationPhase::Established);
        assert_eq!(server.phase(), PresentationPhase::Established);

        let data_payload = [0xa0, 0x03, 0x02, 0x01, 0x01];
        client
            .queue_data::<Infallible>(PresentationData {
                context_identifier: 3,
                single_asn1_type: &data_payload,
            })
            .expect("queue data");
        let mut data = drain(&mut client, usize::MAX);
        assert_eq!(
            consume(&mut server, &mut data),
            Some(PresentationEvent::Data(PresentationPayload {
                context_identifier: 3,
                bytes: data_payload.to_vec(),
            }))
        );
    }
}
