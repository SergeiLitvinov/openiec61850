//! Complete caller-buffer raw MMS/ACSE polling composition.
mod deferred;
use crate::association::{AssociationError, BorrowedClientAssociation};
use crate::confirmed::{
    ConfirmedError, ConfirmedPdu, ConfirmedService, ConfirmedSlot, IdentifyResponse,
    decode_confirmed_response, decode_identify_response, encode_confirmed_request_into,
};
use crate::error_pdu::{
    ConcludeErrorEncoding, ConfirmedErrorPdu, ErrorPduError, ErrorPduLimits, ErrorPduSliceError,
    RejectPdu, ServiceError, decode_conclude_error, decode_confirmed_error, decode_reject,
    encode_conclude_error_with_encoding_into,
};
use crate::server::{
    BorrowedNegotiatedServerParameters, BorrowedServerAssociation, BorrowedServerBuffers,
    CallerConfirmedPduHandler, DispatchError, ServerError, ServerPolicy,
};
use crate::writer::{Writer, measured};
use crate::{
    DecodeLimits, INITIATE_REQUEST, InitiateFields, InitiateRequest, InitiateResponse, MmsError,
};
use core::{error::Error, fmt};
use openiec61850_acse::runner::{
    AcseBuffers, BorrowedAcseEvent, BorrowedAcseRunner, BorrowedAcseRunnerError,
};
use openiec61850_acse::{
    AcseError, AssociateResult, BorrowedAbort, BorrowedAssociateRequest, BorrowedAssociateResponse,
    BorrowedExternal, BorrowedExternals, BorrowedReleaseRequest, BorrowedReleaseResponse,
    DecodedBorrowedAssociateRequest, DecodedBorrowedAssociateResponse, ReleaseResponseReason,
    decode_abort_borrowed, decode_associate_request_borrowed, decode_associate_response_borrowed,
    decode_release_request_borrowed, decode_release_response_borrowed,
};
use openiec61850_ber::{Class, SliceEncodeError, Tag, decode_tlv};
use openiec61850_osi::{SessionConnectionOptions, SessionRunnerConfig, TpktStreamLimits};
use openiec61850_presentation::{BorrowedContextResults, BorrowedContexts};
/// Caller regions for the complete lower stack and retained incoming/outgoing MMS bytes.
pub struct MmsBuffers<'a> {
    /// Caller-memory Presentation/Session/COTP/TPKT/ACSE engine.
    pub acse: AcseBuffers<'a>,
    /// Retained whole APDU/DATA; at least max(Session SSDU,COTP TSDU) bound.
    pub receive_mms: &'a mut [u8],
    /// Encoded Initiate/confirmed/Conclude/dispatch scratch; reused after queue admission.
    pub transmit_mms: &'a mut [u8],
}
/// Reclaimed role-specific caller regions; state is not resumable.
pub enum MmsEndpointBuffers<'a> {
    /// Client invocation slots.
    Client(&'a mut [ConfirmedSlot]),
    /// Server negotiated capability bytes and both invocation directions.
    Server(BorrowedServerBuffers<'a>),
}
/// Observable raw MMS composition phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmsPhase {
    /// Lower/Initiate handshake in progress.
    Starting,
    /// Server has prepared negotiation and awaits the application's ACSE decision.
    Requested,
    /// MMS service is active.
    Associated,
    /// ACSE decision rejected the MMS association.
    Rejected,
    /// Client awaits Conclude response; in-flight unconfirmed DATA can still be delivered.
    Concluding,
    /// Server awaits explicit Conclude acceptance/refusal.
    ConcludeRequested,
    /// MMS is concluded; ACSE/transport cleanup remains.
    Concluded,
    /// ACSE release in progress.
    Releasing,
    /// Association has closed.
    Closed,
    /// ACSE abort has completed locally or arrived from the peer.
    Aborted,
}
/// Borrowed completed client negative outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedMmsNegative<'a> {
    /// Confirmed Error with original invocation and bounded borrowed details.
    Service(ConfirmedErrorPdu<'a>),
    /// Reject of a confirmed request, with a required original invoke ID.
    Rejected(RejectPdu),
}
/// Complete validated upper event, borrowing retained MMS receive/storage bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedMmsEvent<'a> {
    /// Server's provisional negotiation and full AARQ identity/authentication views.
    AssociationRequested {
        /// Complete original AARQ.
        decoded: DecodedBorrowedAssociateRequest<'a>,
        /// Prepared server negotiation, inactive until ACSE acceptance.
        negotiated: BorrowedNegotiatedServerParameters<'a>,
    },
    /// Client accepted AARE and Initiate; views borrow the retained original APDU.
    Associated {
        /// Complete accepted AARE.
        decoded: DecodedBorrowedAssociateResponse<'a>,
        /// Negotiated client parameters.
        negotiated: InitiateResponse<'a>,
    },
    /// Rejected ACSE decision; local client negotiation was cancelled.
    AssociationRejected(DecodedBorrowedAssociateResponse<'a>),
    /// Bounded raw post-Initiate PDU; application validation/correlation is explicit.
    Data(&'a [u8]),
    /// Peer requests Conclude.
    ConcludeRequested,
    /// Client's validated Conclude refusal; negotiated service resumes.
    ConcludeRefused(ServiceError<'a>),
    /// Client's positive Conclude response; ACSE remains for explicit cleanup.
    Concluded,
    /// Server receives RLRQ.
    ReleaseRequested(BorrowedReleaseRequest<'a>),
    /// Client's release was refused; its prior MMS phase is restored.
    ReleaseRefused(BorrowedReleaseResponse<'a>),
    /// Client's release completed.
    Released(BorrowedReleaseResponse<'a>),
    /// Complete peer abort.
    Aborted(BorrowedAbort<'a>),
}

impl fmt::Debug for BorrowedMmsEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssociationRequested { negotiated, .. } => f
                .debug_struct("AssociationRequested")
                .field("negotiated", negotiated)
                .finish_non_exhaustive(),
            Self::Associated { negotiated, .. } => f
                .debug_struct("Associated")
                .field("negotiated", negotiated)
                .finish_non_exhaustive(),
            Self::AssociationRejected(_) => f.write_str("AssociationRejected(..)"),
            Self::Data(bytes) => f
                .debug_struct("Data")
                .field("encoded_len", &bytes.len())
                .finish(),
            Self::ConcludeRequested => f.write_str("ConcludeRequested"),
            Self::ConcludeRefused(error) => f.debug_tuple("ConcludeRefused").field(error).finish(),
            Self::Concluded => f.write_str("Concluded"),
            Self::ReleaseRequested(request) => f
                .debug_struct("ReleaseRequested")
                .field("reason", &request.reason)
                .finish(),
            Self::ReleaseRefused(response) => f
                .debug_struct("ReleaseRefused")
                .field("reason", &response.reason)
                .finish(),
            Self::Released(response) => f
                .debug_struct("Released")
                .field("reason", &response.reason)
                .finish(),
            Self::Aborted(abort) => f
                .debug_struct("Aborted")
                .field("source", &abort.source)
                .field("diagnostic", &abort.diagnostic)
                .finish(),
        }
    }
}

/// Caller-memory composition, codec, state, capacity or application dispatch failure.
#[derive(Debug, Eq, PartialEq)]
pub enum BorrowedMmsRunnerError<E> {
    /// Lower complete protocol engine failure.
    Acse(BorrowedAcseRunnerError<E>),
    /// Client lifecycle/correlation failure.
    Client(AssociationError),
    /// Server policy/correlation failure.
    Server(ServerError),
    /// Typed variable-access/name-list input, output, quota or count failure.
    VariableAccess(crate::variable_access::VariableAccessError),
    /// Typed Status/GetNameList codec or output validation failure.
    Service(crate::services::ServiceError),
    /// Caller-memory file service/name/page/chunk validation or output failure.
    File(crate::file_service::FileError),
    /// Core MMS codec/output failure.
    Mms(MmsError),
    /// Retained ACSE APDU re-validation failure.
    Apdu(AcseError),
    /// Negative or Conclude PDU validation failure.
    Negative(ErrorPduError),
    /// Wrong endpoint/phase or incompatible current operation.
    UnexpectedState,
    /// User information must contain exactly one correctly referenced Initiate PDU.
    InvalidUserInformation,
    /// Supplied accepted AARE must not already contain user information.
    InvalidResponse,
    /// Invalid empty NULL Conclude request/response.
    InvalidConcludePdu,
    /// Complete MMS PDU byte quota.
    PduLimit(usize),
    /// Caller receive/scratch region cannot hold the complete requirement.
    StorageTooSmall {
        /// Region requiring additional capacity.
        resource: &'static str,
        /// Complete required byte count.
        required: usize,
    },
    /// A callback reply is saved for queue retry; no automatic callback replay is allowed.
    PendingReply,
}
impl<E: fmt::Display> fmt::Display for BorrowedMmsRunnerError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acse(e) => e.fmt(f),
            Self::Client(e) => e.fmt(f),
            Self::Server(e) => e.fmt(f),
            Self::Mms(e) => e.fmt(f),
            Self::Service(e) => e.fmt(f),
            Self::VariableAccess(e) => e.fmt(f),
            Self::File(e) => e.fmt(f),
            Self::Apdu(e) => e.fmt(f),
            Self::Negative(e) => e.fmt(f),
            Self::PduLimit(n) => write!(f, "MMS PDU exceeds {n}"),
            Self::StorageTooSmall { resource, required } => {
                write!(f, "MMS {resource} requires {required} bytes")
            }
            Self::UnexpectedState => f.write_str("invalid MMS runner state"),
            Self::InvalidUserInformation => f.write_str("invalid MMS Initiate user information"),
            Self::InvalidResponse => f.write_str("invalid MMS ACSE decision shape"),
            Self::InvalidConcludePdu => f.write_str("invalid MMS Conclude PDU"),
            Self::PendingReply => f.write_str("MMS reply awaits queue retry"),
        }
    }
}
impl<E: Error + 'static> Error for BorrowedMmsRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acse(e) => Some(e),
            Self::Client(e) => Some(e),
            Self::Server(e) => Some(e),
            Self::Mms(e) => Some(e),
            Self::Service(e) => Some(e),
            Self::VariableAccess(e) => Some(e),
            Self::File(e) => Some(e),
            Self::Apdu(e) => Some(e),
            Self::Negative(e) => Some(e),
            _ => None,
        }
    }
}
enum Endpoint<'p, 'm> {
    Client(BorrowedClientAssociation<'m>),
    Server(BorrowedServerAssociation<'p, 'm>),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Request,
    Response,
    Data,
    ReleaseRequest,
    ReleaseResponse,
    Abort,
}
#[derive(Clone, Copy)]
struct Pending {
    kind: Kind,
    length: usize,
}
/// Raw complete OSI/ACSE/MMS runner with caller storage and explicit application I/O.
/// Caller-memory typed service/model/IED adapters can compose this engine with the
/// existing complete raw negotiation, correlation, release/abort and Conclude profile.
/// No clock, executor, transport owner, automatic callback retry or replay is installed.
pub struct BorrowedMmsRunner<'policy, 'memory> {
    acse: BorrowedAcseRunner<'memory>,
    endpoint: Endpoint<'policy, 'memory>,
    phase: MmsPhase,
    release_resume: MmsPhase,
    data_context_identifier: i64,
    acse_limits: openiec61850_acse::DecodeLimits,
    mms_limits: DecodeLimits,
    receive: &'memory mut [u8],
    transmit: &'memory mut [u8],
    pending: Option<Pending>,
    last_received: Option<Pending>,
    initiate_response_len: usize,
    prepared_reply: Option<usize>,
    dispatched: bool,
}
fn sole_initiate<E>(
    values: BorrowedExternals<'_>,
    identifier: i64,
) -> Result<&[u8], BorrowedMmsRunnerError<E>> {
    let mut iter = values.iter();
    let Some(value) = iter.next() else {
        return Err(BorrowedMmsRunnerError::InvalidUserInformation);
    };
    if iter.next().is_some() || value.indirect_reference != Some(identifier) {
        return Err(BorrowedMmsRunnerError::InvalidUserInformation);
    }
    Ok(value.single_asn1_type)
}
fn null_pdu<E>(input: &[u8], number: u32) -> Result<(), BorrowedMmsRunnerError<E>> {
    let (pdu, rest) = decode_tlv(input).map_err(|_| BorrowedMmsRunnerError::InvalidConcludePdu)?;
    if pdu.tag != Tag::new(Class::ContextSpecific, false, number)
        || !pdu.value.is_empty()
        || !rest.is_empty()
    {
        return Err(BorrowedMmsRunnerError::InvalidConcludePdu);
    }
    Ok(())
}
impl<'p, 'm> BorrowedMmsRunner<'p, 'm> {
    /// Build a complete initiating stack with all-buffer preflight before any writes.
    /// AARQ user information must be empty; this constructor owns its sole MMS EXTERNAL.
    /// # Errors
    /// Any upper/lower configuration, codec, quota or exact caller-storage failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent layers and explicit caller regions"
    )]
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        session_connect: SessionConnectionOptions<'_>,
        presentation_limits: openiec61850_presentation::DecodeLimits,
        calling_selector: Option<&[u8]>,
        called_selector: Option<&[u8]>,
        contexts: BorrowedContexts<'_>,
        acse_context_identifier: i64,
        data_context_identifier: i64,
        acse_limits: openiec61850_acse::DecodeLimits,
        mms_limits: DecodeLimits,
        acse_request: &BorrowedAssociateRequest<'_>,
        initiate_request: InitiateRequest<'_>,
        initiate_deadline: u64,
        mut buffers: MmsBuffers<'m>,
        slots: &'m mut [ConfirmedSlot],
    ) -> Result<Self, BorrowedMmsRunnerError<E>> {
        if !acse_request.user_information.is_empty() {
            return Err(BorrowedMmsRunnerError::InvalidUserInformation);
        }
        Self::receive_capacity(buffers.receive_mms.len(), session_config, maximum_tsdu_len)?;
        let fields = InitiateFields {
            local_detail: initiate_request.local_detail_calling,
            max_calling: initiate_request.proposed_max_outstanding_calling,
            max_called: initiate_request.proposed_max_outstanding_called,
            nesting: initiate_request.proposed_nesting_level,
            version: initiate_request.proposed_version,
            parameter_cbb: initiate_request.proposed_parameter_cbb,
            services: initiate_request.services_supported_calling,
        };
        let length = measured(|writer: &mut Writer<'_>| {
            crate::initiate::encode_initiate(INITIATE_REQUEST, fields, writer)
        })
        .map_err(|e| BorrowedMmsRunnerError::Mms(MmsError::from(e)))?;
        if buffers.transmit_mms.len() < length {
            return Err(BorrowedMmsRunnerError::StorageTooSmall {
                resource: "transmit MMS",
                required: length,
            });
        }
        let information = [BorrowedExternal {
            direct_reference: None,
            indirect_reference: Some(data_context_identifier),
            single_asn1_type: &buffers.transmit_mms[..length],
        }];
        let request = BorrowedAssociateRequest {
            user_information: BorrowedExternals::from_slice(&information),
            ..*acse_request
        };
        BorrowedAcseRunner::preflight_initiator(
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
            &request,
            &mut buffers.acse,
        )
        .map_err(BorrowedMmsRunnerError::Acse)?;
        let mut client = BorrowedClientAssociation::with_limits(slots, mms_limits);
        client
            .begin(initiate_request, initiate_deadline, buffers.transmit_mms)
            .map_err(BorrowedMmsRunnerError::Client)?;
        let information = [BorrowedExternal {
            direct_reference: None,
            indirect_reference: Some(data_context_identifier),
            single_asn1_type: &buffers.transmit_mms[..length],
        }];
        let request = BorrowedAssociateRequest {
            user_information: BorrowedExternals::from_slice(&information),
            ..*acse_request
        };
        let acse = BorrowedAcseRunner::initiator(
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
            &request,
            buffers.acse,
        )
        .map_err(BorrowedMmsRunnerError::Acse)?;
        Ok(Self {
            acse,
            endpoint: Endpoint::Client(client),
            phase: MmsPhase::Starting,
            release_resume: MmsPhase::Associated,
            data_context_identifier,
            acse_limits,
            mms_limits,
            receive: buffers.receive_mms,
            transmit: buffers.transmit_mms,
            pending: None,
            last_received: None,
            initiate_response_len: 0,
            dispatched: false,
            prepared_reply: None,
        })
    }
    /// Build a complete responder borrowing immutable policy, without writing caller regions.
    /// # Errors
    /// Existing lower configuration/capacity failure or complete upper receive requirement.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent layers and explicit caller regions"
    )]
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        session_config: SessionRunnerConfig,
        presentation_limits: openiec61850_presentation::DecodeLimits,
        acse_context_identifier: i64,
        data_context_identifier: i64,
        acse_limits: openiec61850_acse::DecodeLimits,
        mms_limits: DecodeLimits,
        policy: ServerPolicy<'p>,
        buffers: MmsBuffers<'m>,
        server_buffers: BorrowedServerBuffers<'m>,
    ) -> Result<Self, BorrowedMmsRunnerError<E>> {
        Self::receive_capacity(buffers.receive_mms.len(), session_config, maximum_tsdu_len)?;
        let acse = BorrowedAcseRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            presentation_limits,
            acse_context_identifier,
            data_context_identifier,
            acse_limits,
            buffers.acse,
        )
        .map_err(BorrowedMmsRunnerError::Acse)?;
        Ok(Self {
            acse,
            endpoint: Endpoint::Server(BorrowedServerAssociation::with_limits(
                policy,
                server_buffers,
                mms_limits,
            )),
            phase: MmsPhase::Starting,
            release_resume: MmsPhase::Associated,
            data_context_identifier,
            acse_limits,
            mms_limits,
            receive: buffers.receive_mms,
            transmit: buffers.transmit_mms,
            pending: None,
            last_received: None,
            initiate_response_len: 0,
            dispatched: false,
            prepared_reply: None,
        })
    }
    fn receive_capacity<E>(
        available: usize,
        session: SessionRunnerConfig,
        tsdu: usize,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        let required = session.maximum_ssdu_len.max(tsdu);
        if available < required {
            Err(BorrowedMmsRunnerError::StorageTooSmall {
                resource: "receive MMS",
                required,
            })
        } else {
            Ok(())
        }
    }
    /// Current complete MMS composition phase.
    pub const fn phase(&self) -> MmsPhase {
        self.phase
    }
    /// Lower injected pumping, readiness and explicit pending/discard APIs.
    /// Advanced direct mutations must preserve the MMS engine's phase/admission invariants.
    pub fn acse_mut(&mut self) -> &mut BorrowedAcseRunner<'m> {
        &mut self.acse
    }
    /// Start lower COTP negotiation for a client.
    /// # Errors
    /// Wrong role or lower configuration/state/queue failure.
    pub fn begin<E>(
        &mut self,
        calling: Option<&[u8]>,
        called: Option<&[u8]>,
        exponent: Option<u8>,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Client(_)) {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        self.acse
            .begin(calling, called, exponent)
            .map_err(BorrowedMmsRunnerError::Acse)
    }
    /// Original latest copied complete APDU/DATA, borrowing until the next mutable call.
    pub fn received_payload(&self) -> Option<&[u8]> {
        self.last_received.map(|p| &self.receive[..p.length])
    }
    /// Failing retained MMS boundary input; later lower input is not processed until retry/discard.
    pub fn pending_pdu(&self) -> Option<&[u8]> {
        self.pending.map(|p| &self.receive[..p.length])
    }
    /// Explicitly discard upper pending input. Already committed ACSE/lower state is not undone.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.pending.take().is_some()
    }
    fn stage<E>(&mut self) -> Result<(), BorrowedMmsRunnerError<E>> {
        let kind = match self
            .acse
            .process_next()
            .map_err(BorrowedMmsRunnerError::Acse)?
        {
            None => return Ok(()),
            Some(BorrowedAcseEvent::AssociateRequest { .. }) => Kind::Request,
            Some(BorrowedAcseEvent::AssociateResponse { .. }) => Kind::Response,
            Some(BorrowedAcseEvent::Data(_)) => Kind::Data,
            Some(BorrowedAcseEvent::ReleaseRequested(_)) => Kind::ReleaseRequest,
            Some(BorrowedAcseEvent::Released(_)) => Kind::ReleaseResponse,
            Some(BorrowedAcseEvent::Aborted(_)) => Kind::Abort,
        };
        let bytes = self
            .acse
            .received_payload()
            .ok_or(BorrowedMmsRunnerError::UnexpectedState)?;
        self.receive[..bytes.len()].copy_from_slice(bytes);
        let pending = Pending {
            kind,
            length: bytes.len(),
        };
        self.pending = Some(pending);
        self.last_received = Some(pending);
        self.dispatched = false;
        Ok(())
    }
    /// Process one lower event or retry retained MMS input. Upper failures retain exact bytes.
    /// Lower ACSE/Presentation/Session transitions are already committed and cannot be undone.
    /// # Errors
    /// Lower, role/phase, Initiate/quota/deadline/policy, Conclude or retained APDU validation.
    #[allow(
        clippy::too_many_lines,
        reason = "one exhaustive borrowed event transition keeps upper commit and retained-input handling together"
    )]
    pub fn process_next<E>(
        &mut self,
        now: u64,
    ) -> Result<Option<BorrowedMmsEvent<'_>>, BorrowedMmsRunnerError<E>> {
        if self.prepared_reply.is_some() {
            return Err(BorrowedMmsRunnerError::PendingReply);
        }
        if self.pending.is_none() {
            self.stage()?;
        }
        let Some(pending) = self.pending else {
            return Ok(None);
        };
        let bytes = &self.receive[..pending.length];
        let event = match pending.kind {
            Kind::Request => {
                if self.phase != MmsPhase::Starting {
                    return Err(BorrowedMmsRunnerError::UnexpectedState);
                }
                let Endpoint::Server(server) = &mut self.endpoint else {
                    return Err(BorrowedMmsRunnerError::UnexpectedState);
                };
                let decoded = decode_associate_request_borrowed(bytes, self.acse_limits)
                    .map_err(BorrowedMmsRunnerError::Apdu)?;
                let initiate =
                    sole_initiate(decoded.user_information, self.data_context_identifier)?;
                let length = server
                    .accept_initiate(initiate, self.transmit)
                    .map_err(BorrowedMmsRunnerError::Server)?;
                self.initiate_response_len = length;
                self.phase = MmsPhase::Requested;
                BorrowedMmsEvent::AssociationRequested {
                    decoded,
                    negotiated: server
                        .negotiated()
                        .ok_or(BorrowedMmsRunnerError::UnexpectedState)?,
                }
            }
            Kind::Response => {
                if self.phase != MmsPhase::Starting {
                    return Err(BorrowedMmsRunnerError::UnexpectedState);
                }
                let Endpoint::Client(client) = &mut self.endpoint else {
                    return Err(BorrowedMmsRunnerError::UnexpectedState);
                };
                let decoded = decode_associate_response_borrowed(bytes, self.acse_limits)
                    .map_err(BorrowedMmsRunnerError::Apdu)?;
                if decoded.result == AssociateResult::Accepted {
                    let initiate =
                        sole_initiate(decoded.user_information, self.data_context_identifier)?;
                    let negotiated = client
                        .accept_response(initiate, now)
                        .map_err(BorrowedMmsRunnerError::Client)?;
                    self.phase = MmsPhase::Associated;
                    BorrowedMmsEvent::Associated {
                        decoded,
                        negotiated,
                    }
                } else {
                    client.cancel();
                    self.phase = MmsPhase::Rejected;
                    BorrowedMmsEvent::AssociationRejected(decoded)
                }
            }
            Kind::Data => {
                if bytes.len() > self.mms_limits.max_pdu_size {
                    return Err(BorrowedMmsRunnerError::PduLimit(
                        self.mms_limits.max_pdu_size,
                    ));
                }
                if self.phase == MmsPhase::Concluding {
                    let Endpoint::Client(client) = &mut self.endpoint else {
                        return Err(BorrowedMmsRunnerError::UnexpectedState);
                    };
                    if bytes.first() == Some(&0xa3) {
                        BorrowedMmsEvent::Data(bytes)
                    } else if bytes.first() == Some(&0xad) {
                        let error = decode_conclude_error(
                            bytes,
                            ErrorPduLimits {
                                max_pdu_size: self.mms_limits.max_pdu_size,
                                ..ErrorPduLimits::default()
                            },
                        )
                        .map_err(BorrowedMmsRunnerError::Negative)?;
                        client
                            .resume_after_conclude()
                            .map_err(BorrowedMmsRunnerError::Client)?;
                        self.phase = MmsPhase::Associated;
                        BorrowedMmsEvent::ConcludeRefused(error)
                    } else {
                        null_pdu(bytes, 12)?;
                        client
                            .finish_conclude()
                            .map_err(BorrowedMmsRunnerError::Client)?;
                        self.phase = MmsPhase::Concluded;
                        BorrowedMmsEvent::Concluded
                    }
                } else {
                    if self.phase != MmsPhase::Associated {
                        return Err(BorrowedMmsRunnerError::UnexpectedState);
                    }
                    if bytes.first() == Some(&0x8b) {
                        if !matches!(self.endpoint, Endpoint::Server(_)) {
                            return Err(BorrowedMmsRunnerError::UnexpectedState);
                        }
                        null_pdu(bytes, 11)?;
                        self.phase = MmsPhase::ConcludeRequested;
                        BorrowedMmsEvent::ConcludeRequested
                    } else {
                        BorrowedMmsEvent::Data(bytes)
                    }
                }
            }
            Kind::ReleaseRequest => {
                if !matches!(self.endpoint, Endpoint::Server(_)) {
                    return Err(BorrowedMmsRunnerError::UnexpectedState);
                }
                let request = decode_release_request_borrowed(bytes, self.acse_limits)
                    .map_err(BorrowedMmsRunnerError::Apdu)?;
                self.release_resume = self.phase;
                self.phase = MmsPhase::Releasing;
                BorrowedMmsEvent::ReleaseRequested(request)
            }
            Kind::ReleaseResponse => {
                if !matches!(self.endpoint, Endpoint::Client(_))
                    || self.phase != MmsPhase::Releasing
                {
                    return Err(BorrowedMmsRunnerError::UnexpectedState);
                }
                let response = decode_release_response_borrowed(bytes, self.acse_limits)
                    .map_err(BorrowedMmsRunnerError::Apdu)?;
                if response.reason == Some(ReleaseResponseReason::NotFinished) {
                    self.phase = self.release_resume;
                    BorrowedMmsEvent::ReleaseRefused(response)
                } else {
                    match &mut self.endpoint {
                        Endpoint::Client(client) => client.cancel(),
                        Endpoint::Server(server) => server.close(),
                    }
                    self.phase = MmsPhase::Closed;
                    BorrowedMmsEvent::Released(response)
                }
            }
            Kind::Abort => {
                let abort = decode_abort_borrowed(bytes, self.acse_limits)
                    .map_err(BorrowedMmsRunnerError::Apdu)?;
                match &mut self.endpoint {
                    Endpoint::Client(client) => client.cancel(),
                    Endpoint::Server(server) => server.close(),
                }
                self.phase = MmsPhase::Aborted;
                BorrowedMmsEvent::Aborted(abort)
            }
        };
        self.pending = None;
        Ok(Some(event))
    }
}

impl<'m> BorrowedMmsRunner<'_, 'm> {
    fn active<E>(&self) -> Result<(), BorrowedMmsRunnerError<E>> {
        if self.prepared_reply.is_some() {
            return Err(BorrowedMmsRunnerError::PendingReply);
        }
        if self.phase != MmsPhase::Associated {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        Ok(())
    }
    /// Conservative outgoing MMS budget combining local codec capacity and negotiated peer detail.
    /// The incoming codec budget is independent. Before negotiation only local capacity applies.
    pub fn transmit_pdu_limit(&self) -> usize {
        let peer = match &self.endpoint {
            Endpoint::Client(client) => client.peer_receive_pdu_limit().map(|n| n as usize),
            Endpoint::Server(server) => Some(server.transmit_pdu_limit()),
        };
        peer.map_or(self.mms_limits.max_pdu_size, |peer| {
            peer.min(self.mms_limits.max_pdu_size)
        })
    }
    fn quota<E>(&self, length: usize) -> Result<(), BorrowedMmsRunnerError<E>> {
        let maximum = self.transmit_pdu_limit();
        if length > maximum {
            Err(BorrowedMmsRunnerError::PduLimit(maximum))
        } else {
            Ok(())
        }
    }
    fn check_framed_transmit_capacity<E>(
        &self,
        length: usize,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.quota(length)?;
        if !self.acse.data_fits_empty_transmit_queue(length) {
            return Err(BorrowedMmsRunnerError::PduLimit(
                self.framed_pdu_limit(length),
            ));
        }
        Ok(())
    }
    /// Admit the server's ACSE decision and commit the prepared MMS negotiation.
    /// # Errors
    /// Role/phase, accepted response shape, or lower queue/codec failure.
    pub fn respond<E>(
        &mut self,
        session_selector: Option<&[u8]>,
        presentation_selector: Option<&[u8]>,
        results: BorrowedContextResults<'_>,
        response: &BorrowedAssociateResponse<'_>,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        if self.phase != MmsPhase::Requested {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        let accepted = response.result == AssociateResult::Accepted;
        if accepted && !response.user_information.is_empty() {
            return Err(BorrowedMmsRunnerError::InvalidResponse);
        }
        let information = [BorrowedExternal {
            direct_reference: None,
            indirect_reference: Some(self.data_context_identifier),
            single_asn1_type: &self.transmit[..self.initiate_response_len],
        }];
        let response = BorrowedAssociateResponse {
            user_information: if accepted {
                BorrowedExternals::from_slice(&information)
            } else {
                response.user_information
            },
            ..*response
        };
        self.acse
            .respond(session_selector, presentation_selector, results, &response)
            .map_err(BorrowedMmsRunnerError::Acse)?;
        if accepted {
            self.phase = MmsPhase::Associated;
        } else {
            server.close();
            self.phase = MmsPhase::Rejected;
        }
        Ok(())
    }
    /// Queue a bounded raw MMS PDU after negotiation.
    /// # Errors
    /// Phase, pending callback reply, PDU quota or lower admission failure.
    pub fn queue_data<E>(&mut self, bytes: &[u8]) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        self.check_framed_transmit_capacity(bytes.len())?;
        self.acse
            .queue_data(bytes)
            .map_err(BorrowedMmsRunnerError::Acse)
    }
    /// Queue an unsolicited report using caller scratch, without allocating or registering an ID.
    /// # Errors
    /// Inactive state, invalid report, quotas/capacity or lower admission failure.
    pub fn queue_information_report<E>(
        &mut self,
        report: crate::variable_access::information_report::BorrowedInformationReport<'_>,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.framed_transmit_pdu_limit();
        let length = crate::variable_access::information_report::encode_information_report_into(
            report,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.acse
            .queue_data(&self.transmit[..length])
            .map_err(BorrowedMmsRunnerError::Acse)
    }
    /// Validate the last unsolicited report without retiring any confirmed invocation.
    /// # Errors
    /// Inactive state, missing DATA, malformed report or exceeded quotas.
    pub fn accept_received_information_report<E>(
        &self,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<
        crate::variable_access::information_report::BorrowedInformationReport<'_>,
        BorrowedMmsRunnerError<E>,
    > {
        crate::variable_access::information_report::decode_information_report_borrowed(
            self.response_payload()?,
            limits,
        )
        .map_err(BorrowedMmsRunnerError::VariableAccess)
    }
    /// Queue a generic confirmed request; registration rolls back on failed admission.
    /// Size refusal leaves scratch untouched. Queue refusal rolls back the active request.
    /// # Errors
    /// Phase/role, encoding/quota, invocation capacity or lower admission failure.
    pub fn queue_confirmed_request<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        service: ConfirmedService<'_>,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = encode_confirmed_request_into(
            ConfirmedPdu { invoke_id, service },
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| {
            if Self::is_peer_pdu_refusal(&error, local, peer) {
                BorrowedMmsRunnerError::PduLimit(peer)
            } else {
                BorrowedMmsRunnerError::Client(AssociationError::Confirmed(
                    ConfirmedError::BerSlice(error),
                ))
            }
        })?;
        self.queue_encoded_confirmed(invoke_id, deadline, length)
    }
    fn queue_encoded_confirmed<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        length: usize,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.check_framed_transmit_capacity(length)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .register_confirmed(invoke_id, deadline)
            .map_err(BorrowedMmsRunnerError::Client)?;
        if let Err(error) = self.acse.queue_data(&self.transmit[..length]) {
            client
                .cancel_confirmed(invoke_id)
                .map_err(BorrowedMmsRunnerError::Client)?;
            return Err(BorrowedMmsRunnerError::Acse(error));
        }
        Ok(())
    }
    /// Queue the core Identify service.
    /// # Errors
    /// Same state, capacity and admission failures as a generic confirmed request.
    pub fn queue_identify<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.queue_confirmed_request(
            invoke_id,
            deadline,
            ConfirmedService {
                tag_number: 2,
                constructed: false,
                contents: &[],
            },
        )
    }
    /// Cancel an invocation locally; this sends no wire Cancel.
    /// # Errors
    /// Invalid phase/role or unknown invocation.
    pub fn cancel_operation<E>(&mut self, invoke_id: u32) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .cancel_confirmed(invoke_id)
            .map_err(BorrowedMmsRunnerError::Client)
    }
    /// Expire requests into caller output, atomically on output capacity failure.
    /// # Errors
    /// Invalid phase/role or insufficient expired-ID output.
    pub fn expire_confirmed_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, BorrowedMmsRunnerError<E>> {
        self.active()?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .expire_confirmed_into(now, output)
            .map_err(BorrowedMmsRunnerError::Client)
    }
    fn data_length<E>(&self) -> Result<usize, BorrowedMmsRunnerError<E>> {
        self.active()?;
        if self.pending.is_some() {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        match self.last_received {
            Some(Pending {
                kind: Kind::Data,
                length,
            }) => Ok(length),
            _ => Err(BorrowedMmsRunnerError::UnexpectedState),
        }
    }
    pub(super) fn response_payload<E>(&self) -> Result<&[u8], BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        Ok(&self.receive[..length])
    }
    pub(super) fn client_pending_count(&self) -> Option<usize> {
        match &self.endpoint {
            Endpoint::Client(client) => Some(client.pending_count()),
            Endpoint::Server(_) => None,
        }
    }
    /// Validate and correlate the last raw ConfirmedResponse before returning its view.
    /// Service-specific validation is the application's responsibility.
    /// # Errors
    /// Wrong phase/role, malformed PDU, unknown ID or elapsed deadline.
    pub fn accept_received_confirmed_response<E>(
        &mut self,
        now: u64,
    ) -> Result<ConfirmedPdu<'_>, BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        let response = decode_confirmed_response(&self.receive[..length])
            .map_err(|e| BorrowedMmsRunnerError::Client(AssociationError::Confirmed(e)))?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.invoke_id, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Validate all Identify fields before retiring the invocation.
    /// # Errors
    /// Wrong phase/role, malformed Identify, unknown ID or deadline expiry.
    pub fn accept_received_identify_response<E>(
        &mut self,
        now: u64,
    ) -> Result<(u32, IdentifyResponse<'_>), BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        let response = decode_confirmed_response(&self.receive[..length])
            .map_err(|e| BorrowedMmsRunnerError::Client(AssociationError::Confirmed(e)))?;
        let identify = decode_identify_response(&self.receive[..length])
            .map_err(|e| BorrowedMmsRunnerError::Client(AssociationError::Confirmed(e)))?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.invoke_id, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(identify)
    }
    /// Decode ConfirmedError or confirmed-request Reject before retiring its ID.
    /// # Errors
    /// Invalid negative shape/category, absent/unknown ID, wrong role or expiry.
    pub fn accept_received_negative_response<E>(
        &mut self,
        now: u64,
    ) -> Result<BorrowedMmsNegative<'_>, BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        let bytes = &self.receive[..length];
        let (id, response) = decode_negative(bytes)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(id, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Admit Conclude only after every client invocation has completed.
    /// # Errors
    /// Role/state, outstanding requests, quota or lower admission failure.
    pub fn queue_conclude<E>(&mut self) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        self.check_framed_transmit_capacity(2)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        if client.pending_count() != 0 {
            return Err(BorrowedMmsRunnerError::Client(
                AssociationError::OutstandingRequests(client.pending_count()),
            ));
        }
        self.acse
            .queue_data(&[0x8b, 0])
            .map_err(BorrowedMmsRunnerError::Acse)?;
        client
            .begin_conclude()
            .map_err(BorrowedMmsRunnerError::Client)?;
        self.phase = MmsPhase::Concluding;
        Ok(())
    }
    /// Accept a peer Conclude after complete lower queue admission.
    /// # Errors
    /// Role/phase, quota or lower queue failure.
    pub fn respond_conclude<E>(&mut self) -> Result<(), BorrowedMmsRunnerError<E>> {
        if self.phase != MmsPhase::ConcludeRequested {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        self.check_framed_transmit_capacity(2)?;
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        self.acse
            .queue_data(&[0x8c, 0])
            .map_err(BorrowedMmsRunnerError::Acse)?;
        server.close();
        self.phase = MmsPhase::Concluded;
        Ok(())
    }
    /// Refuse Conclude with explicit outbound compatibility encoding.
    /// # Errors
    /// Role/phase, negative codec/output limits or lower admission failure.
    pub fn reject_conclude<E>(
        &mut self,
        error: ServiceError<'_>,
        encoding: ConcludeErrorEncoding,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        if self.phase != MmsPhase::ConcludeRequested
            || !matches!(self.endpoint, Endpoint::Server(_))
        {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        let local = self.transmit.len();
        let peer = self.framed_pdu_limit(self.transmit_pdu_limit());
        let length = encode_conclude_error_with_encoding_into(
            error,
            ErrorPduLimits {
                max_pdu_size: self.mms_limits.max_pdu_size,
                ..ErrorPduLimits::default()
            },
            encoding,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| match error {
            ErrorPduSliceError::Output(ref size)
                if Self::is_peer_pdu_refusal(size, local, peer) =>
            {
                BorrowedMmsRunnerError::PduLimit(peer)
            }
            error => BorrowedMmsRunnerError::Negative(error.into()),
        })?;
        self.acse
            .queue_data(&self.transmit[..length])
            .map_err(BorrowedMmsRunnerError::Acse)?;
        self.phase = MmsPhase::Associated;
        Ok(())
    }
    /// Begin client ACSE cleanup, preserving the previous MMS phase on refusal.
    /// # Errors
    /// Wrong phase/role, pending reply or lower admission failure.
    pub fn begin_release<E>(
        &mut self,
        request: BorrowedReleaseRequest<'_>,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        if self.prepared_reply.is_some() {
            return Err(BorrowedMmsRunnerError::PendingReply);
        }
        if !matches!(self.phase, MmsPhase::Associated | MmsPhase::Concluded)
            || !matches!(self.endpoint, Endpoint::Client(_))
        {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        self.acse
            .begin_release(request)
            .map_err(BorrowedMmsRunnerError::Acse)?;
        self.release_resume = self.phase;
        self.phase = MmsPhase::Releasing;
        Ok(())
    }
    /// Respond to release; NotFinished restores the exact pre-release MMS phase.
    /// # Errors
    /// Wrong phase/role or lower admission failure.
    pub fn respond_release<E>(
        &mut self,
        response: BorrowedReleaseResponse<'_>,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        if self.phase != MmsPhase::Releasing {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        }
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        self.acse
            .respond_release(response)
            .map_err(BorrowedMmsRunnerError::Acse)?;
        if response.reason == Some(ReleaseResponseReason::NotFinished) {
            self.phase = self.release_resume;
        } else {
            server.close();
            self.phase = MmsPhase::Closed;
        }
        Ok(())
    }
    /// Admit abort before clearing MMS state and any retained callback reply.
    /// # Errors
    /// ACSE/lower state, codec or admission failure.
    pub fn abort<E>(&mut self, abort: BorrowedAbort<'_>) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.acse
            .abort(abort)
            .map_err(BorrowedMmsRunnerError::Acse)?;
        match &mut self.endpoint {
            Endpoint::Client(client) => client.cancel(),
            Endpoint::Server(server) => server.close(),
        }
        self.prepared_reply = None;
        self.phase = MmsPhase::Aborted;
        Ok(())
    }
    /// Inspect a saved callback reply whose lower queue admission failed.
    pub fn prepared_response(&self) -> Option<&[u8]> {
        self.prepared_reply.map(|length| &self.transmit[..length])
    }
    /// Retry the saved bytes without invoking the application callback again.
    /// # Errors
    /// No saved reply, invalid state or lower admission failure; bytes remain on failure.
    pub fn retry_prepared_response<E>(&mut self) -> Result<(), BorrowedMmsRunnerError<E>> {
        let length = self
            .prepared_reply
            .ok_or(BorrowedMmsRunnerError::UnexpectedState)?;
        self.quota(length)?;
        self.acse
            .queue_data(&self.transmit[..length])
            .map_err(BorrowedMmsRunnerError::Acse)?;
        self.prepared_reply = None;
        self.dispatched = true;
        Ok(())
    }
    /// Discard a saved reply without replaying or rolling back application side effects.
    pub fn discard_prepared_response(&mut self) {
        self.prepared_reply = None;
        self.dispatched = true;
    }
    /// Reclaim every original caller region; protocol state is not resumable.
    pub fn into_buffers(self) -> (MmsBuffers<'m>, MmsEndpointBuffers<'m>) {
        let endpoint = match self.endpoint {
            Endpoint::Client(client) => MmsEndpointBuffers::Client(client.into_storage()),
            Endpoint::Server(server) => MmsEndpointBuffers::Server(server.into_buffers()),
        };
        (
            MmsBuffers {
                acse: self.acse.into_buffers(),
                receive_mms: self.receive,
                transmit_mms: self.transmit,
            },
            endpoint,
        )
    }
}

pub(super) fn decode_negative<E>(
    bytes: &[u8],
) -> Result<(u32, BorrowedMmsNegative<'_>), BorrowedMmsRunnerError<E>> {
    if bytes.first() == Some(&0xa2) {
        let error = decode_confirmed_error(bytes).map_err(BorrowedMmsRunnerError::Negative)?;
        Ok((error.invoke_id, BorrowedMmsNegative::Service(error)))
    } else {
        let reject = decode_reject(bytes).map_err(BorrowedMmsRunnerError::Negative)?;
        if reject.reason.pdu_type != 1 {
            return Err(BorrowedMmsRunnerError::InvalidResponse);
        }
        Ok((
            reject
                .original_invoke_id
                .ok_or(BorrowedMmsRunnerError::InvalidResponse)?,
            BorrowedMmsNegative::Rejected(reject),
        ))
    }
}

/// Application dispatch or protocol admission failure.
#[derive(Debug, Eq, PartialEq)]
pub enum BorrowedMmsDispatchError<E, H> {
    /// Runner state or lower queue failure; a validated reply may remain saved.
    Runner(BorrowedMmsRunnerError<E>),
    /// Core server validation or application callback failure.
    Dispatch(DispatchError<H>),
}
impl<E: fmt::Display, H: fmt::Display> fmt::Display for BorrowedMmsDispatchError<E, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runner(e) => e.fmt(f),
            Self::Dispatch(e) => e.fmt(f),
        }
    }
}
impl<E: Error + 'static, H: Error + 'static> Error for BorrowedMmsDispatchError<E, H> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Runner(e) => e,
            Self::Dispatch(e) => e,
        })
    }
}
impl BorrowedMmsRunner<'_, '_> {
    /// Dispatch the last complete request once and admit its validated reply.
    /// If admission fails, retry the saved reply rather than invoking the handler again.
    /// Handler/scratch failures may have application side effects; they are not rolled back.
    /// # Errors
    /// State/role, already dispatched request, core dispatch failure or lower admission.
    pub fn dispatch_received_pdu<E, H: CallerConfirmedPduHandler>(
        &mut self,
        scratch: &mut [u8],
        handler: &mut H,
    ) -> Result<(), BorrowedMmsDispatchError<E, H::Error>> {
        let length = self
            .data_length()
            .map_err(BorrowedMmsDispatchError::Runner)?;
        if self.dispatched || self.prepared_reply.is_some() {
            return Err(BorrowedMmsDispatchError::Runner(
                BorrowedMmsRunnerError::UnexpectedState,
            ));
        }
        let output_limit = self.framed_transmit_pdu_limit();
        let maximum = output_limit.min(scratch.len());
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(BorrowedMmsDispatchError::Runner(
                BorrowedMmsRunnerError::UnexpectedState,
            ));
        };
        let length = server
            .dispatch_confirmed_pdu_into(
                &self.receive[..length],
                &mut scratch[..maximum],
                &mut self.transmit[..output_limit],
                handler,
            )
            .map_err(BorrowedMmsDispatchError::Dispatch)?;
        self.prepared_reply = Some(length);
        self.quota(length)
            .map_err(BorrowedMmsDispatchError::Runner)?;
        self.retry_prepared_response()
            .map_err(BorrowedMmsDispatchError::Runner)
    }
}

impl BorrowedMmsRunner<'_, '_> {
    /// Queue a typed Status request with caller scratch and admission-safe correlation.
    /// # Errors
    /// Wrong phase/role, output/PDU capacity, invocation limits or lower admission.
    pub fn queue_status<E>(
        &mut self,
        id: u32,
        deadline: u64,
        extended: bool,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::services::encode_status_request_into(
            id,
            extended,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::service_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Queue a typed GetNameList request without temporary owned buffers.
    ///
    /// Variable type discovery is available through queue_get_variable_access_attributes.
    /// # Errors
    /// Invalid identifiers, state/role, capacity/correlation or lower admission.
    pub fn queue_get_name_list<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: crate::services::GetNameListRequest<'_>,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::services::encode_get_name_list_request_into(
            id,
            request,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::service_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Queue name-based variable type discovery using caller scratch and invocation slots.
    /// # Errors
    /// Invalid state/name/limits, capacity/correlation or lower admission failure.
    pub fn queue_get_variable_access_attributes<E>(
        &mut self,
        id: u32,
        deadline: u64,
        name: crate::variable_access::ObjectName<'_>,
        limits: crate::variable_access::type_description::TypeLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::variable_access::type_description::encode_request_into(
            id,
            name,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Queue ReadJournal in caller memory; the application owns query/continuation policy.
    /// # Errors
    /// Inactive state, invalid fields/quotas, storage or lower admission failure.
    pub fn queue_read_journal<E>(
        &mut self,
        id: u32,
        deadline: u64,
        query: crate::journal::BorrowedJournalQuery<'_>,
        limits: crate::journal::JournalLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::journal::encode_read_journal_into(
            id,
            query,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Validate the complete journal page before retiring an invocation.
    /// # Errors
    /// Malformed fields/Data, exceeded quotas, unknown ID or expired deadline.
    pub fn accept_received_read_journal_response<E>(
        &mut self,
        now: u64,
        limits: crate::journal::JournalLimits,
    ) -> Result<(u32, crate::journal::BorrowedJournalPage<'_>), BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        let response =
            crate::journal::decode_read_journal_borrowed(&self.receive[..length], limits)
                .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Send a page selected by the application without registering/retiring outgoing IDs.
    /// # Errors
    /// State, page/Data/PDU quotas, scratch capacity or lower admission failure.
    pub fn queue_read_journal_response<E>(
        &mut self,
        id: u32,
        entries: &[crate::journal::BorrowedJournalDataEntry<'_>],
        more: bool,
        limits: crate::journal::JournalLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::journal::encode_read_journal_response_into(
            id,
            entries,
            more,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.acse
            .queue_data(&self.transmit[..length])
            .map_err(BorrowedMmsRunnerError::Acse)
    }

    fn is_peer_pdu_refusal(error: &SliceEncodeError, local: usize, peer: usize) -> bool {
        matches!(error, SliceEncodeError::BufferTooSmall { required }
            if *required <= local && *required > peer)
    }

    fn service_encode_error<E>(
        error: crate::services::ServiceError,
        local: usize,
        peer: usize,
    ) -> BorrowedMmsRunnerError<E> {
        use crate::services::ServiceError;
        match error {
            ServiceError::BerSlice(ref size) if Self::is_peer_pdu_refusal(size, local, peer) => {
                BorrowedMmsRunnerError::PduLimit(peer)
            }
            error => BorrowedMmsRunnerError::Service(error),
        }
    }

    fn variable_encode_error<E>(
        error: crate::variable_access::VariableAccessError,
        local: usize,
        peer: usize,
    ) -> BorrowedMmsRunnerError<E> {
        use crate::variable_access::VariableAccessError;
        match error {
            VariableAccessError::BerSlice(ref size)
                if Self::is_peer_pdu_refusal(size, local, peer) =>
            {
                BorrowedMmsRunnerError::PduLimit(peer)
            }
            error => BorrowedMmsRunnerError::VariableAccess(error),
        }
    }
    /// Queue a supported file service using caller scratch and existing invocation slots.
    /// No filesystem, replay, handle owner or pagination policy is installed.
    /// # Errors
    /// Invalid state/names/quotas, output/correlation capacity or lower admission failure.
    pub fn queue_file_request<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: crate::file_service::BorrowedFileRequest<'_>,
        limits: crate::file_service::FileLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::file_service::encode_file_request_into(
            id,
            request,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::file_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Validate a complete file response before retiring its invocation.
    ///
    /// For an incoming/reverse request, queue_file_response sends a separate reply.
    /// The raw caller selects/validates the expected operation; the typed adapter saves it.
    /// # Errors
    /// Invalid state/content/quotas, unknown ID or elapsed deadline.
    pub fn accept_received_file_response<E>(
        &mut self,
        now: u64,
        limits: crate::file_service::FileLimits,
    ) -> Result<(u32, crate::file_service::BorrowedFileResponse<'_>), BorrowedMmsRunnerError<E>>
    {
        let length = self.data_length()?;
        let response =
            crate::file_service::decode_file_response_borrowed(&self.receive[..length], limits)
                .map_err(BorrowedMmsRunnerError::File)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Encode/admit a reply to an application-approved incoming or reverse file request.
    /// Does not register or retire outgoing IDs; the caller owns incoming request policy.
    /// # Errors
    /// Inactive state, invalid response/quotas, scratch/PDU capacity or lower admission.
    pub fn queue_file_response<E>(
        &mut self,
        id: u32,
        response: crate::file_service::BorrowedFileResponse<'_>,
        limits: crate::file_service::FileLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::file_service::encode_file_response_into(
            id,
            response,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::file_encode_error(error, local, peer))?;
        self.acse
            .queue_data(&self.transmit[..length])
            .map_err(BorrowedMmsRunnerError::Acse)
    }
    /// Complete file response capacity including scratch and empty framed queue.
    pub fn file_response_pdu_limit(&self) -> usize {
        self.framed_transmit_pdu_limit()
    }

    /// Maximum outgoing PDU fitting caller scratch and an empty framed queue.
    pub fn framed_transmit_pdu_limit(&self) -> usize {
        self.framed_pdu_limit(self.transmit.len())
    }

    fn framed_pdu_limit(&self, upper: usize) -> usize {
        let mut high = upper.min(self.transmit_pdu_limit());
        if self.acse.data_fits_empty_transmit_queue(high) {
            return high;
        }
        let mut low = 0;
        while low < high {
            let candidate = low + (high - low).div_ceil(2);
            if self.acse.data_fits_empty_transmit_queue(candidate) {
                low = candidate;
            } else {
                high = candidate - 1;
            }
        }
        low
    }
    fn file_encode_error<E>(
        error: crate::file_service::FileError,
        local: usize,
        peer: usize,
    ) -> BorrowedMmsRunnerError<E> {
        use crate::file_service::FileError;
        match error {
            FileError::BerSlice(ref size) if Self::is_peer_pdu_refusal(size, local, peer) => {
                BorrowedMmsRunnerError::PduLimit(peer)
            }
            error => BorrowedMmsRunnerError::File(error),
        }
    }
    /// Validate complete variable attributes and type tree before retiring its invocation.
    /// # Errors
    /// Invalid state/content/quotas, unknown ID or expired deadline.
    pub fn accept_received_get_variable_access_attributes_response<E>(
        &mut self,
        now: u64,
        limits: crate::variable_access::type_description::TypeLimits,
    ) -> Result<
        (
            u32,
            crate::variable_access::type_description::BorrowedVariableAttributes<'_>,
        ),
        BorrowedMmsRunnerError<E>,
    > {
        let length = self.data_length()?;
        let response = crate::variable_access::type_description::decode_response_borrowed(
            &self.receive[..length],
            limits,
        )
        .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Queue a typed Read using only caller transmit storage and invocation slots.
    /// The caller retains operation metadata and expected response count.
    /// # Errors
    /// Invalid selections/quotas, state/role, capacity/correlation or lower admission.
    pub fn queue_read<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: crate::variable_access::BorrowedReadRequest<'_>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::variable_access::encode_read_request_into_with_limits(
            id,
            request,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Queue a typed Write without intermediate heap-backed buffers.
    /// The caller retains operation metadata and expected response count.
    /// # Errors
    /// Invalid counts/names/selections/Data, quotas, state/role or admission/capacity.
    pub fn queue_write<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: crate::variable_access::BorrowedWriteRequest<'_>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        request
            .validate_selection_shapes(limits)
            .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::variable_access::encode_write_request_into_with_limits(
            id,
            request,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Validate all Status fields before correlating and retiring the invocation.
    /// The caller selects the expected service; no typed-operation registry is installed.
    /// # Errors
    /// Invalid Status, wrong phase/role, unknown invocation or deadline expiry.
    pub fn accept_received_status_response<E>(
        &mut self,
        now: u64,
    ) -> Result<(u32, crate::services::StatusResponse<'_>), BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        let response = crate::services::decode_status_response(&self.receive[..length])
            .map_err(BorrowedMmsRunnerError::Service)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Validate the entire name page with explicit quotas before retiring its ID.
    /// Returned identifiers borrow the original receive bytes; consume before pumping again.
    /// The caller selects the expected service and owns pagination/continuation policy.
    /// # Errors
    /// Invalid page/quotas, wrong phase/role, unknown ID or elapsed deadline.
    pub fn accept_received_get_name_list_response<E>(
        &mut self,
        now: u64,
        limits: crate::services::NameListLimits,
    ) -> Result<(u32, crate::services::BorrowedNameListResponse<'_>), BorrowedMmsRunnerError<E>>
    {
        let length = self.data_length()?;
        let response = crate::services::decode_get_name_list_response_borrowed_with_limits(
            &self.receive[..length],
            limits,
        )
        .map_err(BorrowedMmsRunnerError::Service)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
}

impl BorrowedMmsRunner<'_, '_> {
    /// Queue a Define request using caller transmit storage, including AlternateAccess.
    /// # Errors
    /// Invalid names/selections/quotas, wrong state/role, capacity/correlation or admission.
    pub fn queue_define_named_variable_list<E>(
        &mut self,
        id: u32,
        deadline: u64,
        definition: crate::variable_access::BorrowedNamedVariableList<'_>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::variable_access::encode_define_named_variable_list_request_into(
            id,
            definition,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Queue list-attribute discovery in caller output without intermediate owned buffers.
    /// # Errors
    /// Invalid name/quotas, wrong state/role, capacity/correlation or lower admission.
    pub fn queue_get_named_variable_list_attributes<E>(
        &mut self,
        id: u32,
        deadline: u64,
        name: crate::variable_access::ObjectName<'_>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length =
            crate::variable_access::encode_get_named_variable_list_attributes_request_into(
                id,
                name,
                limits,
                &mut self.transmit[..local.min(peer)],
            )
            .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Queue Delete with caller-owned names and original fixed deadline/correlation rules.
    /// # Errors
    /// Invalid names/domain/quotas, wrong state/role, capacity/correlation or admission.
    pub fn queue_delete_named_variable_list<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: crate::variable_access::BorrowedDeleteNamedVariableListRequest<'_>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(), BorrowedMmsRunnerError<E>> {
        self.active()?;
        let local = self.transmit.len();
        let peer = self.transmit_pdu_limit();
        let length = crate::variable_access::encode_delete_named_variable_list_request_into(
            id,
            request,
            limits,
            &mut self.transmit[..local.min(peer)],
        )
        .map_err(|error| Self::variable_encode_error(error, local, peer))?;
        self.queue_encoded_confirmed(id, deadline, length)
    }
    /// Validate the implicit NULL Define success before retiring the original ID.
    /// The caller selects the expected service; slots have no typed-operation metadata.
    /// # Errors
    /// Invalid response, wrong role/phase, unknown invocation or deadline expiry.
    pub fn accept_received_define_named_variable_list_response<E>(
        &mut self,
        now: u64,
    ) -> Result<u32, BorrowedMmsRunnerError<E>> {
        let length = self.data_length()?;
        let id = crate::variable_access::decode_define_named_variable_list_response(
            &self.receive[..length],
        )
        .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(id, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(id)
    }
    /// Validate every attribute, variable and selection before retiring the invocation.
    /// Consume borrowed views before the next mutable runner operation.
    /// # Errors
    /// Malformed response/quotas, wrong role/phase, unknown ID or elapsed deadline.
    pub fn accept_received_get_named_variable_list_attributes_response<E>(
        &mut self,
        now: u64,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<
        (
            u32,
            crate::variable_access::BorrowedNamedVariableListAttributes<'_>,
        ),
        BorrowedMmsRunnerError<E>,
    > {
        let length = self.data_length()?;
        let response =
            crate::variable_access::decode_get_named_variable_list_attributes_response_borrowed(
                &self.receive[..length],
                limits,
            )
            .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Validate both unsigned Delete counters before retiring the invocation.
    /// The caller selects the expected service and owns operation metadata.
    /// # Errors
    /// Malformed/out-of-range counters, wrong phase/role, unknown ID or deadline expiry.
    pub fn accept_received_delete_named_variable_list_response<E>(
        &mut self,
        now: u64,
    ) -> Result<
        (u32, crate::variable_access::DeleteNamedVariableListResponse),
        BorrowedMmsRunnerError<E>,
    > {
        let length = self.data_length()?;
        let response = crate::variable_access::decode_delete_named_variable_list_response(
            &self.receive[..length],
        )
        .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Validate every Read result and the caller's expected count before retiring its ID.
    /// The caller selects the expected service; raw slots retain no typed-operation metadata.
    /// # Errors
    /// Malformed results/Data/quotas/count, wrong role/phase, unknown ID or deadline expiry.
    pub fn accept_received_read_response<E>(
        &mut self,
        now: u64,
        expected_count: Option<usize>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(u32, crate::variable_access::BorrowedAccessResults<'_>), BorrowedMmsRunnerError<E>>
    {
        self.accept_received_read_response_with_specification(now, expected_count, false, limits)
            .map(|(id, response)| (id, response.results))
    }
    /// Validate a complete Read response and its requested specification contract before retiring ID.
    /// When required, an absent specification is an error and preserves correlation for retry.
    /// Names and selections borrow receive storage. The caller must compare their identity with
    /// retained application request storage when that stronger contract is needed.
    /// # Errors
    /// Malformed specification/results/Data, quotas/count, missing required specification,
    /// wrong role/phase, unknown ID or deadline expiry.
    pub fn accept_received_read_response_with_specification<E>(
        &mut self,
        now: u64,
        expected_count: Option<usize>,
        specification_required: bool,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(u32, crate::variable_access::BorrowedReadResponse<'_>), BorrowedMmsRunnerError<E>>
    {
        let length = self.data_length()?;
        let response = crate::variable_access::decode_read_response_with_specification_borrowed(
            &self.receive[..length],
            limits,
        )
        .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        if let Some(expected) =
            expected_count.filter(|expected| response.1.results.len() != *expected)
        {
            return Err(BorrowedMmsRunnerError::VariableAccess(
                crate::variable_access::VariableAccessError::ResultCountMismatch {
                    expected,
                    actual: response.1.results.len(),
                },
            ));
        }
        if specification_required && response.1.variables.is_none() {
            return Err(BorrowedMmsRunnerError::VariableAccess(
                crate::variable_access::VariableAccessError::MissingField(
                    "requested Read specification",
                ),
            ));
        }
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
    /// Validate every Write outcome and the caller's expected count before completing its ID.
    /// The caller selects the expected service; count failure leaves the invocation pending.
    /// # Errors
    /// Malformed results/quotas/count, wrong role/phase, unknown ID or deadline expiry.
    pub fn accept_received_write_response<E>(
        &mut self,
        now: u64,
        expected_count: Option<usize>,
        limits: crate::variable_access::VariableAccessLimits,
    ) -> Result<(u32, crate::variable_access::BorrowedWriteResults<'_>), BorrowedMmsRunnerError<E>>
    {
        let length = self.data_length()?;
        let response = crate::variable_access::decode_write_response_borrowed_with_limits(
            &self.receive[..length],
            limits,
        )
        .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        if let Some(expected) = expected_count.filter(|expected| response.1.len() != *expected) {
            return Err(BorrowedMmsRunnerError::VariableAccess(
                crate::variable_access::VariableAccessError::ResultCountMismatch {
                    expected,
                    actual: response.1.len(),
                },
            ));
        }
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(BorrowedMmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(response.0, now)
            .map_err(BorrowedMmsRunnerError::Client)?;
        Ok(response)
    }
}

mod engineering;
mod polling;
pub use engineering::{CallerMmsDrainState, CallerMmsEngineeringLease};
pub use polling::{CallerMmsIoProgress, CallerMmsPollError, CallerMmsPollTurn};
