//! Complete caller-storage ACSE polling composition.
use super::{AcsePhase, DataDisposition, data_disposition};
use crate::connection::{BorrowedAssociationError, BorrowedInitiator, BorrowedResponder};
use crate::{
    AssociateResult, BorrowedAbort, BorrowedAssociateRequest, BorrowedAssociateResponse,
    BorrowedReleaseRequest, BorrowedReleaseResponse, DecodeLimits, DecodedBorrowedAssociateRequest,
    DecodedBorrowedAssociateResponse, ReleaseResponseReason,
};
use core::{error::Error, fmt};
use openiec61850_osi::{
    SessionConnectionOptions, SessionReleaseKind, SessionRunnerConfig, TpktStreamLimits,
};
use openiec61850_presentation::{
    BorrowedConnectAccept, BorrowedConnectRequest, BorrowedContextResults, BorrowedContexts,
    DecodeLimits as PresentationLimits, PresentationData,
    runner::{
        BorrowedPresentationEvent, BorrowedPresentationRunner, BorrowedPresentationRunnerError,
        PresentationBuffers,
    },
};
/// Caller buffers for all protocol layers and the ACSE boundary.
pub struct AcseBuffers<'a> {
    /// Lower frame/TSDU/SSDU/PPDU and negotiation buffers.
    pub presentation: PresentationBuffers<'a>,
    /// Canonical requested application-context OID contents.
    pub application_context: &'a mut [u8],
    /// Retained incoming APDU/DATA; at least max(Session SSDU bound,COTP TSDU bound).
    pub receive_acse: &'a mut [u8],
    /// Complete outgoing ACSE APDU scratch, reused after lower queue admission.
    pub transmit_acse: &'a mut [u8],
}
/// Fully validated event borrowing runner receive bytes until the next mutable call.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedAcseEvent<'a> {
    /// Complete AARQ and all identity/authentication views; response policy is explicit.
    AssociateRequest {
        /// Validated fields.
        decoded: DecodedBorrowedAssociateRequest<'a>,
        /// Original bounded APDU for policy inspection.
        encoded_apdu: &'a [u8],
    },
    /// Complete AARE and validated selected context.
    AssociateResponse {
        /// Validated fields.
        decoded: DecodedBorrowedAssociateResponse<'a>,
        /// Original bounded APDU.
        encoded_apdu: &'a [u8],
    },
    /// Associated upper-layer PDU, normally MMS.
    Data(&'a [u8]),
    /// Validated RLRQ; response is an explicit application decision.
    ReleaseRequested(BorrowedReleaseRequest<'a>),
    /// Validated RLRE; NotFinished resumes the association.
    Released(BorrowedReleaseResponse<'a>),
    /// Validated ABRT.
    Aborted(BorrowedAbort<'a>),
}
impl fmt::Debug for BorrowedAcseEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssociateRequest {
                decoded,
                encoded_apdu,
            } => f
                .debug_struct("AssociateRequest")
                .field("application_context", &decoded.application_context)
                .field("authentication_present", &decoded.authentication.is_some())
                .field("user_information_count", &decoded.user_information.len())
                .field("encoded_len", &encoded_apdu.len())
                .finish_non_exhaustive(),
            Self::AssociateResponse {
                decoded,
                encoded_apdu,
            } => f
                .debug_struct("AssociateResponse")
                .field("result", &decoded.result)
                .field("diagnostic", &decoded.diagnostic)
                .field("authentication_present", &decoded.authentication.is_some())
                .field("user_information_count", &decoded.user_information.len())
                .field("encoded_len", &encoded_apdu.len())
                .finish_non_exhaustive(),
            Self::Data(bytes) => f
                .debug_struct("Data")
                .field("encoded_len", &bytes.len())
                .finish(),
            Self::ReleaseRequested(request) => f
                .debug_struct("ReleaseRequested")
                .field("reason", &request.reason)
                .field("user_information_count", &request.user_information.len())
                .finish_non_exhaustive(),
            Self::Released(response) => f
                .debug_struct("Released")
                .field("reason", &response.reason)
                .field("user_information_count", &response.user_information.len())
                .finish_non_exhaustive(),
            Self::Aborted(abort) => f
                .debug_struct("Aborted")
                .field("source", &abort.source)
                .field("diagnostic", &abort.diagnostic)
                .field("user_information_count", &abort.user_information.len())
                .finish_non_exhaustive(),
        }
    }
}
/// Core ACSE composition failure without allocated diagnostics.
#[derive(Debug, Eq, PartialEq)]
pub enum BorrowedAcseRunnerError<E> {
    /// Lower Presentation/Session/COTP/framing failure.
    Presentation(BorrowedPresentationRunnerError<E>),
    /// ACSE state/codec/context/storage failure.
    Association(BorrowedAssociationError),
    /// Operation is invalid in the current composed phase.
    UnexpectedPhase {
        /// Current phase.
        actual: AcsePhase,
    },
    /// Wrong lower role/event/context or inconsistent release carrier/reason.
    UnexpectedPresentation,
    /// Incoming storage must retain all complete lower payloads, including invalid APDUs.
    ReceiveStorageTooSmall {
        /// Available bytes.
        available: usize,
        /// Required bytes.
        required: usize,
    },
}
impl<E: fmt::Display> fmt::Display for BorrowedAcseRunnerError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Presentation(error) => error.fmt(f),
            Self::Association(error) => error.fmt(f),
            Self::UnexpectedPhase { actual } => write!(f, "unexpected ACSE phase {actual:?}"),
            Self::UnexpectedPresentation => {
                f.write_str("unexpected presentation event/context for ACSE")
            }
            Self::ReceiveStorageTooSmall {
                available,
                required,
            } => write!(
                f,
                "ACSE receive storage {available} requires {required} bytes"
            ),
        }
    }
}
impl<E: Error + 'static> Error for BorrowedAcseRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Presentation(error) => Some(error),
            Self::Association(error) => Some(error),
            _ => None,
        }
    }
}
enum Association<'a> {
    Initiator(BorrowedInitiator<'a>),
    Responder(BorrowedResponder<'a>),
}
#[derive(Clone, Copy)]
enum IncomingKind {
    Request,
    Response,
    Data,
    Abort,
    Release(SessionReleaseKind),
}
#[derive(Clone, Copy)]
struct Pending {
    kind: IncomingKind,
    context: i64,
    length: usize,
    present: bool,
}
/// TPKT/COTP/Session/Presentation/ACSE endpoint over explicit caller memory.
/// Invalid incoming APDUs are retained until retry or explicit discard. Lower
/// Presentation/Session transitions already completed are not undone by discard.
/// ~~~
/// use core::convert::Infallible;
/// use openiec61850_acse::{DecodeLimits, runner::*};
/// use openiec61850_osi::{CotpBuffers, SessionBuffers, SessionRunnerConfig, TpktStreamLimits};
/// use openiec61850_presentation::{DecodeLimits as PresentationLimits, runner::PresentationBuffers};
/// let mut rx = [0; 512]; let mut tx = [0; 4096]; let mut tsdu = [0; 512];
/// let mut ssdu = [0; 1024]; let mut connection = [0; 512]; let mut session_tx = [0; 512];
/// let mut contexts = [0; 128]; let mut ppdu_rx = [0; 1024]; let mut ppdu_tx = [0; 1024];
/// let mut context = [0; 32]; let mut apdu_rx = [0; 1024]; let mut apdu_tx = [0; 1024];
/// let buffers = AcseBuffers {
///     presentation: PresentationBuffers {
///         session: SessionBuffers {
///             cotp: CotpBuffers { receive_frame: &mut rx, transmit_frame: &mut tx, receive_tsdu: &mut tsdu },
///             receive_ssdu: &mut ssdu, connection: &mut connection, transmit_session: &mut session_tx,
///         },
///         proposed_contexts: &mut contexts, receive_presentation: &mut ppdu_rx, transmit_presentation: &mut ppdu_tx,
///     },
///     application_context: &mut context, receive_acse: &mut apdu_rx, transmit_acse: &mut apdu_tx,
/// };
/// let runner = BorrowedAcseRunner::responder::<Infallible>(
///     2, TpktStreamLimits { maximum_packet_len: 512, maximum_pending_transmit: 4096 }, 512,
///     SessionRunnerConfig { maximum_ssdu_len: 1024, maximum_segment_payload: 124, ..Default::default() },
///     PresentationLimits::default(), 1, 3, DecodeLimits::default(), buffers,
/// )?;
/// assert_eq!(runner.phase(), AcsePhase::Presentation);
/// assert_eq!(runner.into_buffers().receive_acse.len(), 1024);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ~~~
pub struct BorrowedAcseRunner<'a> {
    presentation: BorrowedPresentationRunner<'a>,
    association: Association<'a>,
    phase: AcsePhase,
    acse_context_identifier: i64,
    data_context_identifier: i64,
    receive: &'a mut [u8],
    transmit: &'a mut [u8],
    pending: Option<Pending>,
    received_length: Option<usize>,
}
fn receive_capacity<E>(
    available: usize,
    session: SessionRunnerConfig,
    tsdu: usize,
) -> Result<(), BorrowedAcseRunnerError<E>> {
    let required = session.maximum_ssdu_len.max(tsdu);
    if available < required {
        Err(BorrowedAcseRunnerError::ReceiveStorageTooSmall {
            available,
            required,
        })
    } else {
        Ok(())
    }
}
fn associated_phase(result: AssociateResult) -> AcsePhase {
    if result == AssociateResult::Accepted {
        AcsePhase::Associated
    } else {
        AcsePhase::Rejected
    }
}
fn released_phase(reason: Option<ReleaseResponseReason>) -> AcsePhase {
    if reason == Some(ReleaseResponseReason::NotFinished) {
        AcsePhase::Associated
    } else {
        AcsePhase::Closed
    }
}
fn queue_release<E>(
    presentation: &mut BorrowedPresentationRunner<'_>,
    context: i64,
    kind: SessionReleaseKind,
    bytes: &[u8],
) -> Result<(), BorrowedAcseRunnerError<E>> {
    let data = PresentationData {
        context_identifier: context,
        single_asn1_type: bytes,
    };
    if presentation.session_mut().uses_mms_session_profile() {
        presentation.queue_release(kind, data)
    } else {
        presentation.queue_data(data)
    }
    .map_err(BorrowedAcseRunnerError::Presentation)
}
impl<'a> BorrowedAcseRunner<'a> {
    /// Preflight every layer/buffer before embedding AARQ in CP and retaining context.
    /// Errors preserve every supplied buffer. Construction queues no transport I/O.
    /// # Errors
    /// Invalid ACSE/proposal/configuration/CONNECT or insufficient caller storage.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent layers and explicit negotiation inputs"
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
        contexts: BorrowedContexts<'_>,
        acse_context_identifier: i64,
        data_context_identifier: i64,
        acse_limits: DecodeLimits,
        request: &BorrowedAssociateRequest<'_>,
        mut buffers: AcseBuffers<'a>,
    ) -> Result<Self, BorrowedAcseRunnerError<E>> {
        let length = Self::preflight_initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            session_connect,
            presentation_limits,
            calling_selector,
            called_selector,
            contexts,
            acse_context_identifier,
            data_context_identifier,
            acse_limits,
            request,
            &mut buffers,
        )?;
        let AcseBuffers {
            presentation,
            application_context,
            receive_acse,
            transmit_acse,
        } = buffers;
        let mut association = BorrowedInitiator::with_limits(application_context, acse_limits);
        association
            .send_request(request, transmit_acse)
            .map_err(BorrowedAcseRunnerError::Association)?;
        let cp = BorrowedConnectRequest {
            calling_selector,
            called_selector,
            contexts,
            user_data: Some(PresentationData {
                context_identifier: acse_context_identifier,
                single_asn1_type: &transmit_acse[..length],
            }),
        };
        let presentation = BorrowedPresentationRunner::initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            session_connect,
            presentation_limits,
            cp,
            presentation,
        )
        .map_err(BorrowedAcseRunnerError::Presentation)?;
        Ok(Self {
            presentation,
            association: Association::Initiator(association),
            phase: AcsePhase::Presentation,
            acse_context_identifier,
            data_context_identifier,
            receive: receive_acse,
            transmit: transmit_acse,
            pending: None,
            received_length: None,
        })
    }
    /// Create an idle responder without modifying any caller bytes.
    /// # Errors
    /// Invalid lower configuration or required receive/lower capacity.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent protocol layer configurations"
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
        buffers: AcseBuffers<'a>,
    ) -> Result<Self, BorrowedAcseRunnerError<E>> {
        receive_capacity(buffers.receive_acse.len(), session_config, maximum_tsdu_len)?;
        let presentation = BorrowedPresentationRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            presentation_limits,
            buffers.presentation,
        )
        .map_err(BorrowedAcseRunnerError::Presentation)?;
        Ok(Self {
            presentation,
            association: Association::Responder(BorrowedResponder::with_limits(
                buffers.application_context,
                acse_limits,
            )),
            phase: AcsePhase::Presentation,
            acse_context_identifier,
            data_context_identifier,
            receive: buffers.receive_acse,
            transmit: buffers.transmit_acse,
            pending: None,
            received_length: None,
        })
    }
    /// Validate every ACSE/lower configuration, negotiation field and caller region without writes.
    /// Opaque EXTERNAL payload bytes affect size only, allowing upper layers to measure
    /// their own valid PDU before committing it. This does not validate upper payload semantics.
    /// # Errors
    /// Existing request/ACSE/lower validation or exact caller-storage/queue capacity.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent layer settings and caller regions"
    )]
    pub fn preflight_initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        session_connect: SessionConnectionOptions<'_>,
        presentation_limits: PresentationLimits,
        calling_selector: Option<&[u8]>,
        called_selector: Option<&[u8]>,
        contexts: BorrowedContexts<'_>,
        acse_context_identifier: i64,
        _data_context_identifier: i64,
        acse_limits: DecodeLimits,
        request: &BorrowedAssociateRequest<'_>,
        buffers: &mut AcseBuffers<'_>,
    ) -> Result<usize, BorrowedAcseRunnerError<E>> {
        let presentation = &mut buffers.presentation;
        let application_context = &mut *buffers.application_context;
        let receive_acse = &*buffers.receive_acse;
        let transmit_acse = &*buffers.transmit_acse;
        receive_capacity(receive_acse.len(), session_config, maximum_tsdu_len)?;
        let association = BorrowedInitiator::with_limits(application_context, acse_limits);
        let length = association
            .request_length(request, transmit_acse.len())
            .map_err(BorrowedAcseRunnerError::Association)?;
        let cp = BorrowedConnectRequest {
            calling_selector,
            called_selector,
            contexts,
            user_data: Some(PresentationData {
                context_identifier: acse_context_identifier,
                single_asn1_type: &transmit_acse[..length],
            }),
        };
        // The Presentation single-ASN.1-type payload is opaque. Its intended length
        // completely determines lower encoding/capacity before ACSE writes any bytes.
        BorrowedPresentationRunner::preflight_initiator(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            session_connect,
            presentation_limits,
            cp,
            presentation,
        )
        .map_err(BorrowedAcseRunnerError::Presentation)?;
        Ok(length)
    }
    /// Current composed association phase.
    pub const fn phase(&self) -> AcsePhase {
        self.phase
    }
    /// Lower injected I/O pumping and explicit Session profile.
    pub fn presentation_mut(&mut self) -> &mut BorrowedPresentationRunner<'a> {
        &mut self.presentation
    }
    /// Established local composition without retained APDU input or unfinished lower work.
    /// Does not inspect driver/kernel/peer queues or imply remote acknowledgement.
    pub fn is_locally_drained(&self) -> bool {
        self.phase == AcsePhase::Associated
            && self.pending.is_none()
            && self.presentation.is_locally_drained()
    }
    /// Start COTP negotiation; lower complete queue admission is atomic.
    /// # Errors
    /// Lower role/state/validation or capacity failure.
    pub fn begin<E>(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        size: Option<u8>,
    ) -> Result<(), BorrowedAcseRunnerError<E>> {
        self.presentation
            .begin(calling_tsap, called_tsap, size)
            .map_err(BorrowedAcseRunnerError::Presentation)
    }
    /// Reclaim all original caller buffers, including unchanged tail capacity.
    pub fn into_buffers(self) -> AcseBuffers<'a> {
        let application_context = match self.association {
            Association::Initiator(state) => state.into_storage(),
            Association::Responder(state) => state.into_storage(),
        };
        AcseBuffers {
            presentation: self.presentation.into_buffers(),
            application_context,
            receive_acse: self.receive,
            transmit_acse: self.transmit,
        }
    }
    /// Latest staged complete payload, preserving original APDU/DATA bytes.
    /// Borrow until the next mutable runner call. It can be unvalidated when a lower
    /// processing error is pending; pair successful events with this view for composition.
    /// Discarding a pending APDU does not undo lower state or erase these bytes.
    pub fn received_payload(&self) -> Option<&[u8]> {
        self.received_length.map(|length| &self.receive[..length])
    }
    /// Retained complete APDU/DATA after validation failure; absent payload is empty.
    pub fn pending_apdu(&self) -> Option<&[u8]> {
        self.pending.map(|pending| &self.receive[..pending.length])
    }
    /// Explicitly discard a failing upper payload, without undoing lower transitions.
    /// Failing lower PPDUs/TSDUs require the corresponding lower discard operation.
    pub fn discard_pending_apdu(&mut self) -> bool {
        self.pending.take().is_some()
    }
    fn stage<E>(&mut self) -> Result<(), BorrowedAcseRunnerError<E>> {
        let Some(event) = self
            .presentation
            .process_next()
            .map_err(BorrowedAcseRunnerError::Presentation)?
        else {
            return Ok(());
        };
        let (kind, payload) = match event {
            BorrowedPresentationEvent::ConnectReceived(request) => {
                (IncomingKind::Request, request.user_data)
            }
            BorrowedPresentationEvent::Established(response) => {
                (IncomingKind::Response, response.user_data)
            }
            BorrowedPresentationEvent::Data(data) => (IncomingKind::Data, Some(data)),
            BorrowedPresentationEvent::Aborted(data) => (IncomingKind::Abort, Some(data)),
            BorrowedPresentationEvent::Release { kind, payload } => {
                (IncomingKind::Release(kind), Some(payload))
            }
        };
        let (context, bytes, present) = payload.map_or((0, &[][..], false), |data| {
            (data.context_identifier, data.single_asn1_type, true)
        });
        self.receive[..bytes.len()].copy_from_slice(bytes);
        self.received_length = Some(bytes.len());
        self.pending = Some(Pending {
            kind,
            context,
            length: bytes.len(),
            present,
        });
        Ok(())
    }
    /// Process one complete lower TPDU or retry a retained APDU.
    /// Failed upper validation retains original bytes and ACSE state/phase; lower
    /// Presentation/Session transitions are already committed and remain observable.
    /// # Errors
    /// Lower error, APDU/context/role/phase/quotas or release carrier inconsistency.
    pub fn process_next<E>(
        &mut self,
    ) -> Result<Option<BorrowedAcseEvent<'_>>, BorrowedAcseRunnerError<E>> {
        if self.pending.is_none() {
            self.stage()?;
        }
        let Some(pending) = self.pending else {
            return Ok(None);
        };
        if !pending.present {
            return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
        }
        let bytes = &self.receive[..pending.length];
        let event = match pending.kind {
            IncomingKind::Request => {
                if pending.context != self.acse_context_identifier {
                    return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                }
                let Association::Responder(state) = &mut self.association else {
                    return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                };
                let decoded = state
                    .receive_request(bytes)
                    .map_err(BorrowedAcseRunnerError::Association)?;
                self.phase = AcsePhase::AwaitingResponse;
                BorrowedAcseEvent::AssociateRequest {
                    decoded,
                    encoded_apdu: bytes,
                }
            }
            IncomingKind::Response => {
                if pending.context != self.acse_context_identifier {
                    return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                }
                let Association::Initiator(state) = &mut self.association else {
                    return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                };
                let decoded = state
                    .receive_response(bytes)
                    .map_err(BorrowedAcseRunnerError::Association)?;
                self.phase = associated_phase(decoded.result);
                BorrowedAcseEvent::AssociateResponse {
                    decoded,
                    encoded_apdu: bytes,
                }
            }
            IncomingKind::Data => {
                match data_disposition(
                    self.phase,
                    self.acse_context_identifier,
                    self.data_context_identifier,
                    pending.context,
                    bytes.first(),
                    self.presentation.session_mut().uses_mms_session_profile(),
                ) {
                    DataDisposition::Data => BorrowedAcseEvent::Data(bytes),
                    DataDisposition::Lifecycle => {
                        lifecycle_event(&mut self.association, &mut self.phase, bytes, None)?
                    }
                    DataDisposition::Unexpected => {
                        return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                    }
                }
            }
            IncomingKind::Abort => {
                if pending.context != self.acse_context_identifier || bytes.first() != Some(&0x64) {
                    return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                }
                lifecycle_event(&mut self.association, &mut self.phase, bytes, None)?
            }
            IncomingKind::Release(kind) => {
                if pending.context != self.acse_context_identifier {
                    return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
                }
                lifecycle_event(&mut self.association, &mut self.phase, bytes, Some(kind))?
            }
        };
        self.pending = None;
        Ok(Some(event))
    }
    /// Send AARE inside CPA after an explicit application decision.
    /// ACSE/Presentation states commit only after complete lower ACCEPT queue admission.
    /// Scratch may change on lower admission failure; queued bytes and states do not.
    /// # Errors
    /// Phase/role/context, APDU/CPA validation, bounds or complete queue capacity.
    pub fn respond<E>(
        &mut self,
        session_selector: Option<&[u8]>,
        presentation_selector: Option<&[u8]>,
        context_results: BorrowedContextResults<'_>,
        response: &BorrowedAssociateResponse<'_>,
    ) -> Result<(), BorrowedAcseRunnerError<E>> {
        if self.phase != AcsePhase::AwaitingResponse {
            return Err(BorrowedAcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Association::Responder(state) = &mut self.association else {
            return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
        };
        let length = state
            .prepare_response(response, self.transmit)
            .map_err(BorrowedAcseRunnerError::Association)?;
        self.presentation
            .accept_connect(
                session_selector,
                BorrowedConnectAccept {
                    responding_selector: presentation_selector,
                    context_results,
                    user_data: Some(PresentationData {
                        context_identifier: self.acse_context_identifier,
                        single_asn1_type: &self.transmit[..length],
                    }),
                },
            )
            .map_err(BorrowedAcseRunnerError::Presentation)?;
        state.commit_response(response.result);
        self.phase = associated_phase(response.result);
        Ok(())
    }
    /// Queue one associated MMS or other upper-layer PDU.
    /// # Errors
    /// Wrong phase or lower encoding/quotas/segmentation/admission failure.
    pub fn queue_data<E>(&mut self, bytes: &[u8]) -> Result<(), BorrowedAcseRunnerError<E>> {
        if self.phase != AcsePhase::Associated {
            return Err(BorrowedAcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        self.presentation
            .queue_data(PresentationData {
                context_identifier: self.data_context_identifier,
                single_asn1_type: bytes,
            })
            .map_err(BorrowedAcseRunnerError::Presentation)
    }
    /// Whether an encoded data value fits caller scratch and an empty framed queue.
    pub fn data_fits_empty_transmit_queue(&self, length: usize) -> bool {
        self.phase == AcsePhase::Associated
            && self
                .presentation
                .data_fits_empty_transmit_queue(self.data_context_identifier, length)
    }

    /// Queue RLRQ; phase/state commit after lower admission only.
    /// # Errors
    /// Wrong phase/role or ACSE/lower validation, bounds or queue failure.
    pub fn begin_release<E>(
        &mut self,
        request: BorrowedReleaseRequest<'_>,
    ) -> Result<(), BorrowedAcseRunnerError<E>> {
        if self.phase != AcsePhase::Associated {
            return Err(BorrowedAcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Association::Initiator(state) = &mut self.association else {
            return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
        };
        let length = state
            .prepare_release(request, self.transmit)
            .map_err(BorrowedAcseRunnerError::Association)?;
        queue_release(
            &mut self.presentation,
            self.acse_context_identifier,
            SessionReleaseKind::Finish,
            &self.transmit[..length],
        )?;
        state.commit_release();
        self.phase = AcsePhase::Releasing;
        Ok(())
    }
    /// Queue RLRE; NotFinished resumes the association after admission.
    /// # Errors
    /// Wrong phase/role or ACSE/lower validation, bounds or queue failure.
    pub fn respond_release<E>(
        &mut self,
        response: BorrowedReleaseResponse<'_>,
    ) -> Result<(), BorrowedAcseRunnerError<E>> {
        if self.phase != AcsePhase::Releasing {
            return Err(BorrowedAcseRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Association::Responder(state) = &mut self.association else {
            return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
        };
        let length = state
            .prepare_release(response, self.transmit)
            .map_err(BorrowedAcseRunnerError::Association)?;
        let kind = if response.reason == Some(ReleaseResponseReason::NotFinished) {
            SessionReleaseKind::NotFinished
        } else {
            SessionReleaseKind::Disconnect
        };
        queue_release(
            &mut self.presentation,
            self.acse_context_identifier,
            kind,
            &self.transmit[..length],
        )?;
        state.commit_release(response.reason);
        self.phase = released_phase(response.reason);
        Ok(())
    }
    /// Queue ABRT and commit terminal ACSE state only after lower ARU admission.
    /// The supported lower ARU runner requires an established Presentation connection.
    /// # Errors
    /// Invalid ACSE/lower phase/role, APDU/PPDU, bounds or queue capacity.
    pub fn abort<E>(&mut self, abort: BorrowedAbort<'_>) -> Result<(), BorrowedAcseRunnerError<E>> {
        let length = match &self.association {
            Association::Initiator(state) => state.prepare_abort(abort, self.transmit),
            Association::Responder(state) => state.prepare_abort(abort, self.transmit),
        }
        .map_err(BorrowedAcseRunnerError::Association)?;
        self.presentation
            .queue_abort(PresentationData {
                context_identifier: self.acse_context_identifier,
                single_asn1_type: &self.transmit[..length],
            })
            .map_err(BorrowedAcseRunnerError::Presentation)?;
        match &mut self.association {
            Association::Initiator(state) => state.commit_abort(),
            Association::Responder(state) => state.commit_abort(),
        }
        self.phase = AcsePhase::Aborted;
        Ok(())
    }
}
fn lifecycle_event<'b, E>(
    association: &mut Association<'_>,
    phase: &mut AcsePhase,
    bytes: &'b [u8],
    carrier: Option<SessionReleaseKind>,
) -> Result<BorrowedAcseEvent<'b>, BorrowedAcseRunnerError<E>> {
    if let Some(kind) = carrier {
        let expected = if kind == SessionReleaseKind::Finish {
            0x62
        } else {
            0x63
        };
        if bytes.first() != Some(&expected) {
            return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
        }
        if kind != SessionReleaseKind::Finish {
            let Association::Initiator(state) = association else {
                return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
            };
            let decoded = state
                .preview_release(bytes)
                .map_err(BorrowedAcseRunnerError::Association)?;
            if (decoded.reason == Some(ReleaseResponseReason::NotFinished))
                != (kind == SessionReleaseKind::NotFinished)
            {
                return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
            }
        }
    }
    match bytes.first() {
        Some(0x62) => {
            let Association::Responder(state) = association else {
                return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
            };
            let decoded = state
                .receive_release(bytes)
                .map_err(BorrowedAcseRunnerError::Association)?;
            *phase = AcsePhase::Releasing;
            Ok(BorrowedAcseEvent::ReleaseRequested(decoded))
        }
        Some(0x63) => {
            let Association::Initiator(state) = association else {
                return Err(BorrowedAcseRunnerError::UnexpectedPresentation);
            };
            let decoded = state
                .receive_release(bytes)
                .map_err(BorrowedAcseRunnerError::Association)?;
            *phase = released_phase(decoded.reason);
            Ok(BorrowedAcseEvent::Released(decoded))
        }
        Some(0x64) => {
            let decoded = match association {
                Association::Initiator(state) => state.receive_abort(bytes),
                Association::Responder(state) => state.receive_abort(bytes),
            }
            .map_err(BorrowedAcseRunnerError::Association)?;
            *phase = AcsePhase::Aborted;
            Ok(BorrowedAcseEvent::Aborted(decoded))
        }
        _ => Err(BorrowedAcseRunnerError::UnexpectedPresentation),
    }
}
