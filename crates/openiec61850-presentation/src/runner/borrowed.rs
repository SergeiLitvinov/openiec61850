//! Complete caller-storage Presentation composition over the shared Session engine.
use super::{PresentationPhase, decode_abort_payload};
use crate::connection::{BorrowedConnectionError, BorrowedInitiator, BorrowedResponder};
use crate::{
    BorrowedConnectAccept, BorrowedConnectRequest, BorrowedContextMappings, BorrowedUserAbort,
    DecodeLimits, DecodedBorrowedConnectAccept, DecodedBorrowedConnectRequest, PresentationData,
    PresentationError, PresentationSliceError, decode_presentation_data_with_limits,
    decode_user_abort_borrowed, encode_presentation_data_into, encode_user_abort_into,
};
use core::{error::Error, fmt};
use openiec61850_osi::{
    BorrowedSessionEvent, BorrowedSessionRunner, CotpRunnerError, InitiatorSession, SessionBuffers,
    SessionConnectionOptions, SessionHandshakeSliceError, SessionReleaseKind, SessionRole,
    SessionRunnerConfig, SessionRunnerError, TpktStreamLimits,
};

/// Caller buffers for all composed protocol layers.
pub struct PresentationBuffers<'a> {
    /// Lower frame/TSDU/SSDU/CONNECT and Session scratch buffers.
    pub session: SessionBuffers<'a>,
    /// Canonical proposed contexts, independent of selectors and application payloads.
    pub proposed_contexts: &'a mut [u8],
    /// Retained incoming PPDU; at least max(Session SSDU bound, COTP TSDU bound).
    pub receive_presentation: &'a mut [u8],
    /// PPDU encoding scratch. Exact capacity errors are reported before writes.
    pub transmit_presentation: &'a mut [u8],
}
/// One complete event borrowing runner receive storage until the next mutable call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedPresentationEvent<'a> {
    /// CP plus validated borrowed context/selector/payload views; upper reply is explicit.
    ConnectReceived(DecodedBorrowedConnectRequest<'a>),
    /// CPA and validated negotiation results.
    Established(DecodedBorrowedConnectAccept<'a>),
    /// Supported terminal ARU application payload.
    Aborted(PresentationData<'a>),
    /// Reassembled complete single-ASN.1-type DATA value.
    Data(PresentationData<'a>),
    /// Supported provisional MMS release carrier.
    Release {
        /// FINISH, DISCONNECT or NOT-FINISHED.
        kind: SessionReleaseKind,
        /// Borrowed application payload.
        payload: PresentationData<'a>,
    },
}
/// Core composition failure without allocated diagnostics.
#[derive(Debug, Eq, PartialEq)]
pub enum BorrowedPresentationRunnerError<E> {
    /// Lower runner failure.
    Session(SessionRunnerError<E>),
    /// Negotiation semantics or metadata/output capacity.
    Connection(BorrowedConnectionError),
    /// PPDU decoding / quota failure.
    Presentation(PresentationError),
    /// PPDU output validation / exact capacity failure.
    Encoding(PresentationSliceError),
    /// Operation is invalid in the current presentation phase.
    UnexpectedPhase {
        /// Current phase.
        actual: PresentationPhase,
    },
    /// Lower role/event, omitted PPDU or unsupported ARU context profile.
    UnexpectedEvent,
    /// Incoming storage must retain every complete lower event, including malformed PPDUs.
    ReceiveStorageTooSmall {
        /// Available bytes.
        available: usize,
        /// Required bytes.
        required: usize,
    },
}
impl<E: fmt::Display> fmt::Display for BorrowedPresentationRunnerError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => error.fmt(f),
            Self::Connection(error) => error.fmt(f),
            Self::Presentation(error) => error.fmt(f),
            Self::Encoding(error) => error.fmt(f),
            Self::UnexpectedPhase { actual } => {
                write!(f, "unexpected presentation phase {actual:?}")
            }
            Self::UnexpectedEvent => f.write_str("unexpected presentation event"),
            Self::ReceiveStorageTooSmall {
                available,
                required,
            } => write!(
                f,
                "PPDU receive storage {available} requires {required} bytes"
            ),
        }
    }
}
impl<E: Error + 'static> Error for BorrowedPresentationRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Session(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Presentation(error) => Some(error),
            Self::Encoding(error) => Some(error),
            _ => None,
        }
    }
}
enum Negotiation<'a> {
    Initiator(BorrowedInitiator<'a>),
    Responder(BorrowedResponder<'a>),
}
impl Negotiation<'_> {
    fn abort(&mut self) {
        match self {
            Self::Initiator(state) => state.commit_abort(),
            Self::Responder(state) => state.commit_abort(),
        }
    }
}
#[derive(Clone, Copy)]
enum IncomingKind {
    Connect,
    Accept,
    Data,
    Abort,
    Release(SessionReleaseKind),
}
#[derive(Clone, Copy)]
struct Pending {
    kind: IncomingKind,
    length: usize,
    present: bool,
}
/// Composed caller-memory TPKT/COTP/Session/Presentation polling endpoint.
/// All protocol processing is core-only. The injected I/O adapter defines its own
/// allocation and wait policy. Pending invalid PPDUs block later event processing
/// until explicit discard; lower Session transitions are not undone by discard.
pub struct BorrowedPresentationRunner<'a> {
    session: BorrowedSessionRunner<'a>,
    negotiation: Negotiation<'a>,
    phase: PresentationPhase,
    limits: DecodeLimits,
    receive: &'a mut [u8],
    transmit: &'a mut [u8],
    pending: Option<Pending>,
}
fn receive_capacity<E>(
    available: usize,
    config: SessionRunnerConfig,
    tsdu: usize,
) -> Result<(), BorrowedPresentationRunnerError<E>> {
    let required = config.maximum_ssdu_len.max(tsdu);
    if available < required {
        Err(BorrowedPresentationRunnerError::ReceiveStorageTooSmall {
            available,
            required,
        })
    } else {
        Ok(())
    }
}
fn connect_options<'a>(
    options: SessionConnectionOptions<'a>,
    cp: &'a [u8],
) -> SessionConnectionOptions<'a> {
    SessionConnectionOptions {
        user_data: Some(cp),
        ..options
    }
}
fn connect_size<E>(
    options: SessionConnectionOptions<'_>,
    maximum: usize,
) -> Result<(), BorrowedPresentationRunnerError<E>> {
    let required = match InitiatorSession::new().encode_connect_into(options, &mut []) {
        Ok(length) | Err(SessionHandshakeSliceError::BufferTooSmall { required: length }) => length,
        Err(SessionHandshakeSliceError::Invalid(error)) => {
            return Err(BorrowedPresentationRunnerError::Session(
                SessionRunnerError::Handshake(error),
            ));
        }
    };
    if required > maximum {
        return Err(BorrowedPresentationRunnerError::Session(
            SessionRunnerError::Cotp(CotpRunnerError::TsduTooLarge {
                maximum,
                actual: required,
            }),
        ));
    }
    Ok(())
}
impl<'a> BorrowedPresentationRunner<'a> {
    /// Create an initiator retaining CP in lower CONNECT and canonical context metadata.
    /// All validation/capacities are checked before any caller bytes are changed.
    /// # Errors
    /// Invalid negotiation/Session/COTP configuration or insufficient caller storage.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit independent layer and caller storage configuration"
    )]
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        session_connect: SessionConnectionOptions<'_>,
        presentation_limits: DecodeLimits,
        request: BorrowedConnectRequest<'_>,
        buffers: PresentationBuffers<'a>,
    ) -> Result<Self, BorrowedPresentationRunnerError<E>> {
        let mut buffers = buffers;
        let cp_length = Self::preflight_initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            session_connect,
            presentation_limits,
            request,
            &mut buffers,
        )?;
        let mut negotiation =
            BorrowedInitiator::new(buffers.proposed_contexts, presentation_limits);
        let session_buffers = buffers.session;
        negotiation
            .send_request_into(request, buffers.transmit_presentation)
            .map_err(BorrowedPresentationRunnerError::Connection)?;
        let session = BorrowedSessionRunner::initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            connect_options(session_connect, &buffers.transmit_presentation[..cp_length]),
            session_buffers,
        )
        .map_err(BorrowedPresentationRunnerError::Session)?;
        Ok(Self {
            session,
            negotiation: Negotiation::Initiator(negotiation),
            phase: PresentationPhase::Session,
            limits: presentation_limits,
            receive: buffers.receive_presentation,
            transmit: buffers.transmit_presentation,
            pending: None,
        })
    }
    /// Validate every initiator layer and caller buffer without modifying any byte.
    /// The returned size is the complete CP length. Upper layers may use opaque
    /// payload bytes of the intended length to preflight before preparing their APDU.
    /// # Errors
    /// Invalid proposal/configuration/CONNECT, quotas or any required caller capacity.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent layer negotiation and caller storage"
    )]
    pub fn preflight_initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        session_connect: SessionConnectionOptions<'_>,
        presentation_limits: DecodeLimits,
        request: BorrowedConnectRequest<'_>,
        buffers: &mut PresentationBuffers<'_>,
    ) -> Result<usize, BorrowedPresentationRunnerError<E>> {
        receive_capacity(
            buffers.receive_presentation.len(),
            session_config,
            maximum_tsdu_len,
        )?;
        let negotiation =
            BorrowedInitiator::new(&mut *buffers.proposed_contexts, presentation_limits);
        let cp_length = negotiation
            .request_length(request, buffers.transmit_presentation.len())
            .map_err(BorrowedPresentationRunnerError::Connection)?;
        // CONNECT validation depends on payload length, not its contents. Probe with
        // unchanged scratch bytes before committing either CP or proposal storage.
        connect_size(
            connect_options(session_connect, &buffers.transmit_presentation[..cp_length]),
            maximum_tsdu_len,
        )?;
        // Constructing an empty responder is non-destructive and validates the same
        // Session/COTP configuration and every lower caller buffer before any encoding.
        let checked = BorrowedSessionRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            openiec61850_osi::SessionBuffers {
                cotp: openiec61850_osi::CotpBuffers {
                    receive_frame: &mut *buffers.session.cotp.receive_frame,
                    transmit_frame: &mut *buffers.session.cotp.transmit_frame,
                    receive_tsdu: &mut *buffers.session.cotp.receive_tsdu,
                },
                receive_ssdu: &mut *buffers.session.receive_ssdu,
                connection: &mut *buffers.session.connection,
                transmit_session: &mut *buffers.session.transmit_session,
            },
        )
        .map_err(BorrowedPresentationRunnerError::Session)?;
        let _ = checked.into_buffers();
        Ok(cp_length)
    }
    /// Create an idle responder without modifying any caller bytes.
    /// # Errors
    /// Invalid layer configuration or undersized receive/lower storage.
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        presentation_limits: DecodeLimits,
        buffers: PresentationBuffers<'a>,
    ) -> Result<Self, BorrowedPresentationRunnerError<E>> {
        receive_capacity(
            buffers.receive_presentation.len(),
            session_config,
            maximum_tsdu_len,
        )?;
        let session = BorrowedSessionRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            buffers.session,
        )
        .map_err(BorrowedPresentationRunnerError::Session)?;
        Ok(Self {
            session,
            negotiation: Negotiation::Responder(BorrowedResponder::new(
                buffers.proposed_contexts,
                presentation_limits,
            )),
            phase: PresentationPhase::Session,
            limits: presentation_limits,
            receive: buffers.receive_presentation,
            transmit: buffers.transmit_presentation,
            pending: None,
        })
    }
    /// Current composed phase.
    pub const fn phase(&self) -> PresentationPhase {
        self.phase
    }
    /// Lower injected stream pumping and explicit transport profile configuration.
    /// Pumping does not invalidate retained PPDU bytes; consume event views first.
    pub fn session_mut(&mut self) -> &mut BorrowedSessionRunner<'a> {
        &mut self.session
    }
    /// Established local composition with no retained PPDU or unfinished lower input/output.
    /// Passive delivered views do not block; this is not physical delivery confirmation.
    pub fn is_locally_drained(&self) -> bool {
        self.phase == PresentationPhase::Established
            && self.pending.is_none()
            && self.session.is_locally_drained()
    }
    /// Start the initiating COTP negotiation; complete queue admission is atomic.
    /// # Errors
    /// Lower role/state/validation or queue capacity.
    pub fn begin<E>(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        size: Option<u8>,
    ) -> Result<(), BorrowedPresentationRunnerError<E>> {
        self.session
            .begin(calling_tsap, called_tsap, size)
            .map_err(BorrowedPresentationRunnerError::Session)
    }
    /// Return all original buffers, without clearing or zeroizing them.
    pub fn into_buffers(self) -> PresentationBuffers<'a> {
        let proposed_contexts = match self.negotiation {
            Negotiation::Initiator(state) => state.into_storage(),
            Negotiation::Responder(state) => state.into_storage(),
        };
        PresentationBuffers {
            session: self.session.into_buffers(),
            proposed_contexts,
            receive_presentation: self.receive,
            transmit_presentation: self.transmit,
        }
    }
    /// Retained complete PPDU after validation failure (absent payload appears empty).
    pub fn pending_ppdu(&self) -> Option<&[u8]> {
        self.pending.map(|pending| &self.receive[..pending.length])
    }
    /// Explicitly skip a failing upper PPDU; lower Session transitions are retained.
    /// This does not discard a failing lower TSDU or roll back CONNECT/release/abort.
    pub fn discard_pending_ppdu(&mut self) -> bool {
        self.pending.take().is_some()
    }
    fn stage<E>(&mut self) -> Result<(), BorrowedPresentationRunnerError<E>> {
        let Some(event) = self
            .session
            .process_next()
            .map_err(BorrowedPresentationRunnerError::Session)?
        else {
            return Ok(());
        };
        let (kind, payload) = match event {
            BorrowedSessionEvent::TransportEstablished(_) => {
                if self.session.role() == SessionRole::Initiator {
                    self.phase = PresentationPhase::AwaitingAccept;
                }
                return Ok(());
            }
            BorrowedSessionEvent::ConnectReceived { user_data } => {
                (IncomingKind::Connect, user_data)
            }
            BorrowedSessionEvent::Established { user_data, .. } => {
                (IncomingKind::Accept, user_data)
            }
            BorrowedSessionEvent::Data(data) => (IncomingKind::Data, Some(data)),
            BorrowedSessionEvent::Aborted(data) => (IncomingKind::Abort, Some(data)),
            BorrowedSessionEvent::Release { kind, data } => {
                (IncomingKind::Release(kind), Some(data))
            }
        };
        let data = payload.unwrap_or(&[]);
        // Constructor guarantees this bound for every Session event, even invalid PPDUs.
        self.receive[..data.len()].copy_from_slice(data);
        self.pending = Some(Pending {
            kind,
            length: data.len(),
            present: payload.is_some(),
        });
        Ok(())
    }
    /// Process one lower TPDU or retry a retained PPDU, returning borrowed views.
    /// Validation failure retains the whole PPDU before later events can be processed.
    /// # Errors
    /// Lower error, complete upper validation/quotas, phase or negotiation semantics.
    pub fn process_next<E>(
        &mut self,
    ) -> Result<Option<BorrowedPresentationEvent<'_>>, BorrowedPresentationRunnerError<E>> {
        if self.pending.is_none() {
            self.stage()?;
        }
        let Some(pending) = self.pending else {
            return Ok(None);
        };
        if !pending.present {
            return Err(BorrowedPresentationRunnerError::UnexpectedEvent);
        }
        let data = &self.receive[..pending.length];
        let event = match pending.kind {
            IncomingKind::Connect => {
                let Negotiation::Responder(negotiation) = &mut self.negotiation else {
                    return Err(BorrowedPresentationRunnerError::UnexpectedEvent);
                };
                let request = negotiation
                    .receive_request(data)
                    .map_err(BorrowedPresentationRunnerError::Connection)?;
                self.phase = PresentationPhase::AwaitingResponse;
                BorrowedPresentationEvent::ConnectReceived(request)
            }
            IncomingKind::Accept => {
                let Negotiation::Initiator(negotiation) = &mut self.negotiation else {
                    return Err(BorrowedPresentationRunnerError::UnexpectedEvent);
                };
                let accept = negotiation
                    .receive_accept(data)
                    .map_err(BorrowedPresentationRunnerError::Connection)?;
                self.phase = PresentationPhase::Established;
                BorrowedPresentationEvent::Established(accept)
            }
            IncomingKind::Data | IncomingKind::Release(_) => {
                if self.phase != PresentationPhase::Established {
                    return Err(BorrowedPresentationRunnerError::UnexpectedPhase {
                        actual: self.phase,
                    });
                }
                let payload = decode_presentation_data_with_limits(data, self.limits)
                    .map_err(BorrowedPresentationRunnerError::Presentation)?;
                match pending.kind {
                    IncomingKind::Release(kind) => {
                        BorrowedPresentationEvent::Release { kind, payload }
                    }
                    _ => BorrowedPresentationEvent::Data(payload),
                }
            }
            IncomingKind::Abort => {
                if self.phase != PresentationPhase::Established {
                    return Err(BorrowedPresentationRunnerError::UnexpectedPhase {
                        actual: self.phase,
                    });
                }
                let payload = decode_abort_payload(data, self.limits)
                    .map_err(BorrowedPresentationRunnerError::Presentation)?
                    .ok_or(BorrowedPresentationRunnerError::UnexpectedEvent)?;
                self.negotiation.abort();
                self.phase = PresentationPhase::Aborted;
                BorrowedPresentationEvent::Aborted(payload)
            }
        };
        self.pending = None;
        Ok(Some(event))
    }
    fn established<E>(&self) -> Result<(), BorrowedPresentationRunnerError<E>> {
        if self.phase == PresentationPhase::Established {
            Ok(())
        } else {
            Err(BorrowedPresentationRunnerError::UnexpectedPhase { actual: self.phase })
        }
    }
    /// Encode CPA into scratch, admit complete Session ACCEPT, then commit both states.
    /// Scratch can change on lower admission failure; queued bytes and states do not.
    /// # Errors
    /// Phase, negotiation/encoding/quotas, Session bounds or complete queue capacity.
    pub fn accept_connect<E>(
        &mut self,
        selector: Option<&[u8]>,
        accept: BorrowedConnectAccept<'_>,
    ) -> Result<(), BorrowedPresentationRunnerError<E>> {
        if self.phase != PresentationPhase::AwaitingResponse {
            return Err(BorrowedPresentationRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Negotiation::Responder(negotiation) = &mut self.negotiation else {
            return Err(BorrowedPresentationRunnerError::UnexpectedEvent);
        };
        let length = negotiation
            .prepare_accept(accept, self.transmit)
            .map_err(BorrowedPresentationRunnerError::Connection)?;
        self.session
            .accept_connect(selector, Some(&self.transmit[..length]))
            .map_err(BorrowedPresentationRunnerError::Session)?;
        negotiation.commit_accept();
        self.phase = PresentationPhase::Established;
        Ok(())
    }
    /// Whether an encoded upper value fits caller scratch and an empty framed queue.
    pub fn data_fits_empty_transmit_queue(&self, context: i64, length: usize) -> bool {
        self.established::<core::convert::Infallible>().is_ok()
            && self.limits.max_pdvs != 0
            && crate::borrowed::single_data_length(context, length).is_ok_and(|length| {
                length <= self.transmit.len().min(self.limits.max_pdu_size)
                    && self
                        .session
                        .check_empty_transmit_queue::<core::convert::Infallible>(length)
                        .is_ok()
            })
    }

    /// Queue a complete DATA value through bounded Session/COTP segmentation.
    /// # Errors
    /// Phase, encoding/PPDU quota or complete lower queue/bounds failure.
    pub fn queue_data<E>(
        &mut self,
        data: PresentationData<'_>,
    ) -> Result<(), BorrowedPresentationRunnerError<E>> {
        self.established()?;
        let length = encode_presentation_data_into(data, self.transmit)
            .map_err(BorrowedPresentationRunnerError::Encoding)?;
        decode_presentation_data_with_limits(&self.transmit[..length], self.limits)
            .map_err(BorrowedPresentationRunnerError::Presentation)?;
        self.session
            .queue_ssdu(&self.transmit[..length])
            .map_err(BorrowedPresentationRunnerError::Session)
    }
    /// Queue a supported provisional MMS release carrier containing a DATA value.
    /// # Errors
    /// Phase, PPDU bounds/encoding, release order or lower admission failure.
    pub fn queue_release<E>(
        &mut self,
        kind: SessionReleaseKind,
        data: PresentationData<'_>,
    ) -> Result<(), BorrowedPresentationRunnerError<E>> {
        self.established()?;
        let length = encode_presentation_data_into(data, self.transmit)
            .map_err(BorrowedPresentationRunnerError::Encoding)?;
        decode_presentation_data_with_limits(&self.transmit[..length], self.limits)
            .map_err(BorrowedPresentationRunnerError::Presentation)?;
        self.session
            .queue_release(kind, &self.transmit[..length])
            .map_err(BorrowedPresentationRunnerError::Session)
    }
    /// Queue the supported established ARU carrier and commit terminal states after admission.
    /// Provider abort and context renegotiation retain the existing unsupported runner profile.
    /// # Errors
    /// Phase, encoding/PPDU quota or lower admission/bounds failure.
    pub fn queue_abort<E>(
        &mut self,
        data: PresentationData<'_>,
    ) -> Result<(), BorrowedPresentationRunnerError<E>> {
        self.established()?;
        let length = encode_user_abort_into(
            BorrowedUserAbort {
                contexts: BorrowedContextMappings::from_slice(&[]),
                user_data: Some(data),
            },
            self.transmit,
        )
        .map_err(BorrowedPresentationRunnerError::Encoding)?;
        decode_user_abort_borrowed(&self.transmit[..length], self.limits)
            .map_err(BorrowedPresentationRunnerError::Presentation)?;
        self.session
            .queue_abort(&self.transmit[..length])
            .map_err(BorrowedPresentationRunnerError::Session)?;
        self.negotiation.abort();
        self.phase = PresentationPhase::Aborted;
        Ok(())
    }
}
