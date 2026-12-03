//! Bounded MMS Initiate composition over the X.227 association runner.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

use alloc::boxed::Box;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
#[path = "conclude.rs"]
mod conclude;
#[path = "deferred.rs"]
mod deferred;
mod transmission;
pub use transmission::PreparedServerOutputKind;
#[path = "files.rs"]
mod files;
#[path = "negative.rs"]
mod negative;
pub use negative::NegativeResponse;

use crate::association::{AssociationError, AssociationState, ClientAssociation};
use crate::confirmed::{
    ConfirmedError, ConfirmedPdu, ConfirmedService, decode_confirmed_response,
    decode_identify_response, encode_bounded_confirmed_request,
};
use crate::data::Data;
use crate::server::{
    ConfirmedPduHandler, ConfirmedServiceHandler, DispatchError, NegotiatedServerParameters,
    ServerAssociation, ServerError, ServerPolicy, ServerState,
};
use crate::services::{
    GetNameListRequest, NameListLimits, ObjectClass, ObjectScope, ServiceError,
    decode_get_name_list_response_with_limits, encode_bounded_get_name_list_request,
};
use crate::variable_access::{
    AccessResult, ReadRequest, VariableAccessError, VariableAccessLimits, WriteRequest,
    WriteResult, decode_read_response_with_limits, decode_write_response_with_limits,
    encode_bounded_read_request, encode_bounded_write_request,
};
use crate::{DecodeLimits as MmsLimits, InitiateRequest, InitiateResponse};
use alloc::collections::{BTreeMap, TryReserveError};
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_acse::runner::{AcseEvent, AcseRunner, AcseRunnerError, OwnedExternal};
use openiec61850_acse::{
    Abort, AbortDiagnostic, AbortSource, AssociateRequest, AssociateResponse, AssociateResult,
    DecodeLimits as AcseLimits, External, ReleaseRequest, ReleaseRequestReason, ReleaseResponse,
    ReleaseResponseReason,
};
use openiec61850_ber::{ObjectIdentifier, SliceEncodeError};
use openiec61850_osi::{SessionConnectionOptions, SessionRunnerConfig, TpktStreamLimits};
use openiec61850_presentation::{
    ContextDefinition, ContextResult, DecodeLimits as PresentationLimits,
};

/// Owned parameters reported after client-side Initiate negotiation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedClientParameters {
    /// Optional implementation-specific PDU detail.
    pub local_detail_called: Option<u32>,
    /// Maximum simultaneous requests sent by this client.
    pub max_outstanding_calling: u16,
    /// Maximum simultaneous requests sent by the server.
    pub max_outstanding_called: u16,
    /// Negotiated data nesting level.
    pub nesting_level: Option<u16>,
    /// Negotiated MMS version.
    pub version: u16,
    /// Unused low bits in `parameter_cbb`.
    pub parameter_cbb_unused_bits: u8,
    /// Negotiated parameter capability bits.
    pub parameter_cbb: Vec<u8>,
    /// Unused low bits in `services_supported`.
    pub services_supported_unused_bits: u8,
    /// Services advertised by the server.
    pub services_supported: Vec<u8>,
}

/// Owned result of the MMS Identify service.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentifyResult {
    /// Vendor name wire octets.
    pub vendor_name: Vec<u8>,
    /// Model name wire octets.
    pub model_name: Vec<u8>,
    /// Product revision wire octets.
    pub revision: Vec<u8>,
}

impl fmt::Debug for IdentifyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifyResult").finish_non_exhaustive()
    }
}

/// Owned page returned by a GetNameList discovery operation.
#[derive(Clone, Eq, PartialEq)]
pub struct NameListPage {
    /// Identifiers in wire order.
    pub identifiers: Vec<Vec<u8>>,
    /// Opaque last wire identifier to pass to the next request.
    pub continue_after: Option<Vec<u8>>,
}

impl fmt::Debug for NameListPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameListPage")
            .field("count", &self.identifiers.len())
            .field("more_follows", &self.continue_after.is_some())
            .finish_non_exhaustive()
    }
}

/// Owned logical-node page derived from domain-specific named-variable identifiers.
#[derive(Clone, Eq, PartialEq)]
pub struct LogicalNodePage {
    /// Distinct logical-node names in first-seen order.
    pub logical_nodes: Vec<Vec<u8>>,
    /// Opaque last wire identifier to pass to the next request.
    pub continue_after: Option<Vec<u8>>,
}

impl fmt::Debug for LogicalNodePage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogicalNodePage")
            .field("count", &self.logical_nodes.len())
            .field("more_follows", &self.continue_after.is_some())
            .finish_non_exhaustive()
    }
}

/// Owned MMS Data value detached from the receive buffer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnedData {
    /// Ordered array elements.
    Array(Vec<Self>),
    /// Ordered structure components.
    Structure(Vec<Self>),
    /// Boolean value.
    Boolean(bool),
    /// Bit string: unused low bits followed by owned octets.
    BitString {
        /// Number of unused low bits in the final octet.
        unused_bits: u8,
        /// Owned bit-string octets.
        bytes: Vec<u8>,
    },
    /// Signed integer.
    Integer(i64),
    /// Unsigned integer.
    Unsigned(u64),
    /// MMS floating-point wire contents.
    FloatingPoint(Vec<u8>),
    /// Octet string.
    OctetString(Vec<u8>),
    /// VisibleString wire octets.
    VisibleString(Vec<u8>),
    /// GeneralizedTime wire contents.
    GeneralizedTime(Vec<u8>),
    /// Binary-time wire contents.
    BinaryTime(Vec<u8>),
    /// Binary-coded decimal value.
    Bcd(i64),
    /// Boolean array bit string.
    BooleanArray {
        /// Number of unused low bits in the final octet.
        unused_bits: u8,
        /// Owned boolean-array octets.
        bytes: Vec<u8>,
    },
    /// ASN.1 object identifier.
    ObjectIdentifier(ObjectIdentifier),
    /// MMSString wire contents.
    MmsString(Vec<u8>),
    /// IEC-compatible eight-octet UTC time value.
    UtcTime(Vec<u8>),
}

/// Owned result of one MMS Read access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadResult {
    /// Data access error integer.
    Failure(i64),
    /// Successfully returned value.
    Success(OwnedData),
}

/// Classification used by reconnect policy; requests are never replayed by the runner itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryClass {
    /// Read-only discovery/observation operation that an application may explicitly retry.
    ReadOnly,
    /// Operation may change peer state and must not be retried without application reconciliation.
    StateChanging,
}

/// Caller-facing action after a terminal connection failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconnectDecision {
    /// Do not reconnect automatically.
    Stop,
    /// Construct a fresh runner after the indicated delay.
    ReconnectAfter {
        /// Delay in the caller's monotonic time unit.
        delay: u64,
    },
}

/// Deterministic bounded reconnect policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectPolicy {
    /// Maximum reconnect attempts after the initial connection.
    pub maximum_attempts: u32,
    /// Initial delay before the first reconnect.
    pub initial_delay: u64,
    /// Maximum delay after exponential backoff.
    pub maximum_delay: u64,
}

impl ReconnectPolicy {
    /// Returns the action for a zero-based reconnect attempt and operation class.
    ///
    /// State-changing operations always stop. Arithmetic saturates before applying the configured
    /// maximum delay.
    #[must_use]
    pub fn decide(self, attempt: u32, retry_class: RetryClass) -> ReconnectDecision {
        if retry_class == RetryClass::StateChanging || attempt >= self.maximum_attempts {
            return ReconnectDecision::Stop;
        }
        let shift = attempt.min(63);
        let multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
        ReconnectDecision::ReconnectAfter {
            delay: self
                .initial_delay
                .saturating_mul(multiplier)
                .min(self.maximum_delay),
        }
    }
}

/// Event delivered above the composed MMS association.
#[derive(Clone, Eq, PartialEq)]
pub enum MmsEvent {
    /// A valid AARQ and MMS Initiate Request await the server application's ACSE decision.
    AssociationRequested {
        /// Requested ACSE application context.
        application_context: ObjectIdentifier,
        /// Whether ACSE authentication information was supplied.
        authentication_present: bool,
        /// Parameters negotiated against server policy, pending application acceptance.
        negotiated: NegotiatedServerParameters,
    },
    /// The client completed ACSE and MMS Initiate negotiation.
    Associated(NegotiatedClientParameters),
    /// The server rejected the ACSE association before MMS became active.
    AssociationRejected,
    /// One post-Initiate MMS PDU.
    Data(Vec<u8>),
    /// Server received a valid MMS Conclude and awaits an explicit positive response.
    ConcludeRequested,
    /// A requested client MMS Conclude received its positive NULL response.
    Concluded,
    /// Peer refused client Conclude; the same MMS association is usable again.
    ConcludeRefused(crate::error_pdu::OwnedServiceError),
    /// Server received an ACSE release request and awaits an application response.
    ReleaseRequested {
        /// Optional release reason.
        reason: Option<ReleaseRequestReason>,
    },
    /// Normal ACSE release completed and MMS state was cleared.
    Released,
    /// Peer declined release with `NotFinished`; the MMS association remains active.
    ReleaseRefused,
    /// ACSE association was aborted and MMS state was cleared.
    Aborted {
        /// Abort source.
        source: AbortSource,
        /// Optional abort diagnostic.
        diagnostic: Option<AbortDiagnostic>,
    },
}

impl fmt::Debug for MmsEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssociationRequested {
                application_context,
                authentication_present,
                negotiated,
            } => f
                .debug_struct("AssociationRequested")
                .field("application_context", application_context)
                .field("authentication_present", authentication_present)
                .field("negotiated", negotiated)
                .finish(),
            Self::Associated(parameters) => f.debug_tuple("Associated").field(parameters).finish(),
            Self::AssociationRejected => f.write_str("AssociationRejected"),
            Self::Data(bytes) => f
                .debug_struct("Data")
                .field("encoded_len", &bytes.len())
                .finish(),
            Self::ConcludeRequested => f.write_str("ConcludeRequested"),
            Self::Concluded => f.write_str("Concluded"),
            Self::ConcludeRefused(error) => f.debug_tuple("ConcludeRefused").field(error).finish(),
            Self::ReleaseRequested { reason } => f
                .debug_struct("ReleaseRequested")
                .field("reason", reason)
                .finish(),
            Self::Released => f.write_str("Released"),
            Self::ReleaseRefused => f.write_str("ReleaseRefused"),
            Self::Aborted { source, diagnostic } => f
                .debug_struct("Aborted")
                .field("source", source)
                .field("diagnostic", diagnostic)
                .finish(),
        }
    }
}

/// Composed ACSE/MMS lifecycle failure.
#[derive(Debug, Eq, PartialEq)]
pub enum MmsRunnerError<E> {
    /// Lower ACSE runner failed.
    Acse(AcseRunnerError<E>),
    /// Client MMS lifecycle failed.
    Client(AssociationError),
    /// Server MMS policy or lifecycle failed.
    Server(ServerError),
    /// Typed MMS service codec failed.
    Service(ServiceError),
    /// Typed variable access codec failed.
    VariableAccess(VariableAccessError),
    /// Typed file-service codec failed.
    File(crate::file_service::FileError),
    /// Negative MMS PDU codec failed.
    Negative(crate::error_pdu::ErrorPduError),
    /// ACSE user-information did not contain exactly one MMS Initiate value for the data context.
    InvalidUserInformation,
    /// The supplied ACSE response does not match the requested composed operation.
    InvalidResponse,
    /// MMS Conclude request/positive response must be one primitive context NULL without trailing data.
    InvalidConcludePdu,
    /// The operation does not apply to this endpoint role or phase.
    UnexpectedState,
    /// An incoming or outgoing MMS PDU exceeds the configured bound.
    PduLimit(usize),
    /// A typed response method does not match the operation registered for its invoke ID.
    UnexpectedOperation,
    /// A response claims another page but supplies no continuation identifier.
    InvalidPagination,
    /// A named-variable identifier cannot be mapped to an IEC 61850 logical node.
    InvalidLogicalNodeIdentifier,
}

/// Confirmed-service dispatch or lower-runner failure.
#[derive(Debug, Eq, PartialEq)]
pub enum MmsDispatchError<StreamError, HandlerError> {
    /// Composed runner or queueing failed.
    Runner(MmsRunnerError<StreamError>),
    /// Server association or application handler rejected the request.
    Dispatch(DispatchError<HandlerError>),
}

impl<StreamError: Display, HandlerError: Display> Display
    for MmsDispatchError<StreamError, HandlerError>
{
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runner(error) => error.fmt(formatter),
            Self::Dispatch(error) => error.fmt(formatter),
        }
    }
}

impl<StreamError: Error + 'static, HandlerError: Error + 'static> Error
    for MmsDispatchError<StreamError, HandlerError>
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Runner(error) => Some(error),
            Self::Dispatch(error) => Some(error),
        }
    }
}

impl<E: Display> Display for MmsRunnerError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acse(error) => write!(formatter, "MMS ACSE error: {error}"),
            Self::Client(error) => write!(formatter, "MMS client error: {error}"),
            Self::Server(error) => write!(formatter, "MMS server error: {error}"),
            Self::Service(error) => write!(formatter, "MMS service error: {error}"),
            Self::File(error) => write!(formatter, "MMS file-service error: {error}"),
            Self::Negative(error) => write!(formatter, "MMS negative-response error: {error}"),
            Self::VariableAccess(error) => write!(formatter, "MMS variable-access error: {error}"),
            Self::InvalidUserInformation => {
                formatter.write_str("invalid MMS Initiate ACSE user-information")
            }
            Self::InvalidConcludePdu => formatter.write_str("invalid MMS Conclude PDU"),
            Self::InvalidResponse => formatter.write_str("invalid composed MMS ACSE response"),
            Self::UnexpectedState => formatter.write_str("unexpected composed MMS runner state"),
            Self::PduLimit(limit) => write!(formatter, "MMS PDU exceeds limit {limit}"),
            Self::UnexpectedOperation => formatter.write_str("unexpected typed MMS operation"),
            Self::InvalidPagination => formatter.write_str("invalid MMS pagination progress"),
            Self::InvalidLogicalNodeIdentifier => {
                formatter.write_str("invalid IEC 61850 logical-node identifier")
            }
        }
    }
}

impl<E: Error + 'static> Error for MmsRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acse(error) => Some(error),
            Self::Client(error) => Some(error),
            Self::Server(error) => Some(error),
            Self::Service(error) => Some(error),
            Self::VariableAccess(error) => Some(error),
            Self::File(error) => Some(error),
            Self::Negative(error) => Some(error),
            _ => None,
        }
    }
}

enum Endpoint {
    Client(ClientAssociation),
    Server {
        active: Box<ServerAssociation>,
        pending: Option<PendingServer>,
    },
}

struct PendingServer {
    candidate: ServerAssociation,
    initiate_response: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TypedOperation {
    Identify,
    LogicalDevices,
    LogicalNodes,
    VariableNames,
    VariableAttributes,
    DefineDataSet,
    DataSetAttributes,
    DeleteDataSets,
    DataSetNames,
    ObtainFile,
    FileOpen,
    FileRead,
    FileClose,
    FileDirectory,
    ReadJournal,
    FileRename,
    FileDelete,
    Read,
    Write,
}

impl TypedOperation {
    const fn retry_class(self) -> RetryClass {
        match self {
            Self::Identify
            | Self::LogicalDevices
            | Self::LogicalNodes
            | Self::VariableNames
            | Self::VariableAttributes
            | Self::DataSetAttributes
            | Self::DataSetNames
            | Self::ReadJournal
            | Self::FileDirectory
            | Self::Read => RetryClass::ReadOnly,
            Self::Write
            | Self::DefineDataSet
            | Self::DeleteDataSets
            | Self::ObtainFile
            | Self::FileOpen
            | Self::FileRead
            | Self::FileClose
            | Self::FileRename
            | Self::FileDelete => RetryClass::StateChanging,
        }
    }
}

/// One operation removed by [`MmsRunner::poll_timeouts`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpiredOperation {
    /// Expired invocation identifier.
    pub invoke_id: u32,
    /// Retry safety classification for a typed operation; `None` for generic requests.
    pub retry_class: Option<RetryClass>,
}

/// Complete bounded TPKT/COTP/Session/Presentation/ACSE/MMS Initiate runner.
pub struct MmsRunner {
    acse: AcseRunner,
    endpoint: Endpoint,
    data_context_identifier: i64,
    maximum_mms_pdu_len: usize,
    typed_operations: BTreeMap<u32, TypedOperation>,
    conclude_pending: conclude::ConcludeState,
    prepared_server_output: Option<transmission::PreparedServerOutput>,
}

impl MmsRunner {
    /// Creates a client and embeds its encoded MMS Initiate Request in AARQ.
    ///
    /// `acse_request.user_information` must be empty because this constructor owns that field.
    ///
    /// # Errors
    ///
    /// Returns MMS/ACSE encoding, configuration, or initial-user-information failures.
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
        acse_limits: AcseLimits,
        mms_limits: MmsLimits,
        acse_request: AssociateRequest<'_>,
        initiate_request: InitiateRequest<'_>,
        initiate_deadline: u64,
    ) -> Result<Self, MmsRunnerError<E>> {
        if !acse_request.user_information.is_empty() {
            return Err(MmsRunnerError::InvalidUserInformation);
        }
        let mut client = ClientAssociation::new();
        let mut initiate = Vec::new();
        client
            .begin(initiate_request, initiate_deadline, &mut initiate)
            .map_err(MmsRunnerError::Client)?;
        let information = [External {
            direct_reference: None,
            indirect_reference: Some(data_context_identifier),
            single_asn1_type: &initiate,
        }];
        let request = AssociateRequest {
            application_context: acse_request.application_context,
            called: acse_request.called,
            calling: acse_request.calling,
            authentication: acse_request.authentication,
            application_context_names: acse_request.application_context_names,
            implementation_information: acse_request.implementation_information,
            user_information: &information,
        };
        let acse = AcseRunner::initiator(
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
        )
        .map_err(MmsRunnerError::Acse)?;
        Ok(Self {
            acse,
            endpoint: Endpoint::Client(client),
            data_context_identifier,
            maximum_mms_pdu_len: mms_limits.max_pdu_size,
            typed_operations: BTreeMap::new(),
            conclude_pending: conclude::ConcludeState::Idle,
            prepared_server_output: None,
        })
    }

    /// Creates a server with an owned MMS negotiation policy.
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
        acse_limits: AcseLimits,
        mms_limits: MmsLimits,
        policy: ServerPolicy<'_>,
    ) -> Result<Self, MmsRunnerError<E>> {
        let acse = AcseRunner::responder(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            session_config,
            presentation_limits,
            acse_context_identifier,
            data_context_identifier,
            acse_limits,
        )
        .map_err(MmsRunnerError::Acse)?;
        Ok(Self {
            acse,
            endpoint: Endpoint::Server {
                active: Box::new(ServerAssociation::new(policy)),
                pending: None,
            },
            data_context_identifier,
            maximum_mms_pdu_len: mms_limits.max_pdu_size,
            typed_operations: BTreeMap::new(),
            conclude_pending: conclude::ConcludeState::Idle,
            prepared_server_output: None,
        })
    }

    /// Exposes the ACSE runner for bounded byte-stream I/O pumping.
    pub fn acse_mut(&mut self) -> &mut AcseRunner {
        &mut self.acse
    }

    /// Starts lower COTP negotiation for a client.
    ///
    /// # Errors
    ///
    /// Returns lower negotiation failures.
    pub fn begin<E>(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        tpdu_size_exponent: Option<u8>,
    ) -> Result<(), MmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Client(_)) {
            return Err(MmsRunnerError::UnexpectedState);
        }
        self.acse
            .begin(calling_tsap, called_tsap, tpdu_size_exponent)
            .map_err(MmsRunnerError::Acse)
    }

    /// Processes at most one complete lower event.
    ///
    /// `now` uses the same caller-selected monotonic time domain as `initiate_deadline`.
    ///
    /// # Errors
    ///
    /// Returns lower, MMS decoding, deadline, policy, or state failures.
    pub fn process_next<E>(&mut self, now: u64) -> Result<Option<MmsEvent>, MmsRunnerError<E>> {
        if self.prepared_server_output.is_some() {
            return Ok(None);
        }
        let Some(event) = self.acse.process_next().map_err(MmsRunnerError::Acse)? else {
            return Ok(None);
        };
        match event {
            AcseEvent::AssociateRequest {
                application_context,
                authentication_present,
                user_information,
                ..
            } => {
                let Endpoint::Server { active, pending } = &mut self.endpoint else {
                    return Err(MmsRunnerError::UnexpectedState);
                };
                if pending.is_some() {
                    return Err(MmsRunnerError::UnexpectedState);
                }
                let initiate = sole_initiate(&user_information, self.data_context_identifier)?;
                let mut candidate = (**active).clone();
                let mut response = Vec::new();
                candidate
                    .accept_initiate(initiate, &mut response)
                    .map_err(MmsRunnerError::Server)?;
                let negotiated = candidate
                    .negotiated()
                    .cloned()
                    .ok_or(MmsRunnerError::UnexpectedState)?;
                *pending = Some(PendingServer {
                    candidate,
                    initiate_response: response,
                });
                Ok(Some(MmsEvent::AssociationRequested {
                    application_context,
                    authentication_present,
                    negotiated,
                }))
            }
            AcseEvent::AssociateResponse {
                result,
                user_information,
                ..
            } => {
                let Endpoint::Client(client) = &mut self.endpoint else {
                    return Err(MmsRunnerError::UnexpectedState);
                };
                if result != AssociateResult::Accepted {
                    client.cancel();
                    return Ok(Some(MmsEvent::AssociationRejected));
                }
                let initiate = sole_initiate(&user_information, self.data_context_identifier)?;
                let response = client
                    .accept_response(initiate, now)
                    .map_err(MmsRunnerError::Client)?;
                Ok(Some(MmsEvent::Associated(owned_response(response))))
            }
            AcseEvent::Data(data) => {
                if self.conclude_pending == conclude::ConcludeState::ClientWaiting {
                    self.require_pdu_len(data.len())?;
                    // A report already in flight can precede the Conclude response.
                    // The receiver validates/opts into delivery; MMS requests stay suspended.
                    if data.first() == Some(&0xa3) {
                        return Ok(Some(MmsEvent::Data(data)));
                    }
                    return self.accept_conclude_response(&data).map(Some);
                }
                if !self.is_associated() {
                    return Err(MmsRunnerError::UnexpectedState);
                }
                self.require_pdu_len(data.len())?;
                if data.first() == Some(&0x8b) {
                    return self.accept_conclude(&data).map(Some);
                }
                Ok(Some(MmsEvent::Data(data)))
            }
            AcseEvent::ReleaseRequested { reason, .. } => {
                if !matches!(self.endpoint, Endpoint::Server { .. }) {
                    return Err(MmsRunnerError::UnexpectedState);
                }
                Ok(Some(MmsEvent::ReleaseRequested { reason }))
            }
            AcseEvent::Released { reason, .. } => {
                if !matches!(self.endpoint, Endpoint::Client(_)) {
                    return Err(MmsRunnerError::UnexpectedState);
                }
                if reason == Some(ReleaseResponseReason::NotFinished) {
                    Ok(Some(MmsEvent::ReleaseRefused))
                } else {
                    self.clear_association();
                    Ok(Some(MmsEvent::Released))
                }
            }
            AcseEvent::Aborted {
                source, diagnostic, ..
            } => {
                self.clear_association();
                Ok(Some(MmsEvent::Aborted { source, diagnostic }))
            }
        }
    }

    /// Sends the application's ACSE decision and, on acceptance, the pending Initiate Response.
    ///
    /// Accepted responses must not supply their own user-information. Rejections are passed through
    /// without an MMS Initiate Response and discard the pending MMS negotiation.
    ///
    /// # Errors
    ///
    /// Returns response-shape, state, or lower queueing failures.
    pub fn respond<E>(
        &mut self,
        session_responding_selector: Option<&[u8]>,
        presentation_responding_selector: Option<&[u8]>,
        context_results: &[ContextResult],
        response: AssociateResponse<'_>,
    ) -> Result<(), MmsRunnerError<E>> {
        let Endpoint::Server { active, pending } = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        let Some(waiting) = pending.as_ref() else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        if response.result == AssociateResult::Accepted && !response.user_information.is_empty() {
            return Err(MmsRunnerError::InvalidResponse);
        }
        let information = [External {
            direct_reference: None,
            indirect_reference: Some(self.data_context_identifier),
            single_asn1_type: &waiting.initiate_response,
        }];
        let composed = AssociateResponse {
            application_context: response.application_context,
            result: response.result,
            diagnostic: response.diagnostic,
            responding: response.responding,
            authentication: response.authentication,
            application_context_names: response.application_context_names,
            implementation_information: response.implementation_information,
            user_information: if response.result == AssociateResult::Accepted {
                &information
            } else {
                response.user_information
            },
        };
        self.acse
            .respond(
                session_responding_selector,
                presentation_responding_selector,
                context_results,
                composed,
            )
            .map_err(MmsRunnerError::Acse)?;
        let waiting = pending.take().ok_or(MmsRunnerError::UnexpectedState)?;
        if response.result == AssociateResult::Accepted {
            **active = waiting.candidate;
        }
        Ok(())
    }

    /// Queues one post-Initiate MMS PDU.
    ///
    /// # Errors
    ///
    /// Returns lower state, encoding, segmentation, or capacity failures.
    pub fn queue_data<E>(&mut self, data: &[u8]) -> Result<(), MmsRunnerError<E>> {
        if self.prepared_server_output.is_some() {
            return Err(MmsRunnerError::UnexpectedState);
        }
        if !self.is_associated() {
            return Err(MmsRunnerError::UnexpectedState);
        }
        self.require_pdu_len(data.len())?;
        if matches!(self.endpoint, Endpoint::Server { .. }) {
            self.check_server_transmit_len(data.len())?;
        } else {
            self.require_client_transmit_len(data.len())?;
        }
        self.acse.queue_data(data).map_err(MmsRunnerError::Acse)
    }

    /// Initiates normal client-side ACSE release.
    ///
    /// Pending MMS requests remain tracked until RLRE completes or an abort is observed.
    ///
    /// # Errors
    ///
    /// Returns role/state, ACSE encoding, or lower queueing failures.
    pub fn begin_release<E>(
        &mut self,
        reason: Option<ReleaseRequestReason>,
    ) -> Result<(), MmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Client(_))
            || (!self.is_associated()
                && self.conclude_pending != conclude::ConcludeState::ClientConcluded)
        {
            return Err(MmsRunnerError::UnexpectedState);
        }
        self.acse
            .begin_release(ReleaseRequest {
                reason,
                user_information: &[],
            })
            .map_err(MmsRunnerError::Acse)
    }

    /// Answers a server-side release request.
    ///
    /// `NotFinished` keeps MMS active. Any other response clears server association state after
    /// RLRE is queued successfully.
    ///
    /// # Errors
    ///
    /// Returns role/state, ACSE encoding, or lower queueing failures.
    pub fn respond_release<E>(
        &mut self,
        reason: Option<ReleaseResponseReason>,
    ) -> Result<(), MmsRunnerError<E>> {
        if self.prepared_server_output.is_some() {
            return Err(MmsRunnerError::UnexpectedState);
        }
        if !matches!(self.endpoint, Endpoint::Server { .. }) {
            return Err(MmsRunnerError::UnexpectedState);
        }
        self.acse
            .respond_release(ReleaseResponse {
                reason,
                user_information: &[],
            })
            .map_err(MmsRunnerError::Acse)?;
        if reason != Some(ReleaseResponseReason::NotFinished) {
            self.clear_association();
        }
        Ok(())
    }

    /// Aborts ACSE and clears all MMS request/association state after successful queueing.
    ///
    /// # Errors
    ///
    /// Returns ACSE state/encoding or lower queueing failures.
    pub fn abort<E>(
        &mut self,
        source: AbortSource,
        diagnostic: Option<AbortDiagnostic>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.acse
            .abort(Abort {
                source,
                diagnostic,
                user_information: &[],
            })
            .map_err(MmsRunnerError::Acse)?;
        self.clear_association();
        Ok(())
    }

    /// Atomically registers and queues one generic client Confirmed-RequestPDU.
    ///
    /// # Errors
    ///
    /// Returns role/state, invoke-ID capacity, or lower queueing failures. Registration is rolled
    /// back when the lower queue rejects the encoded PDU.
    pub fn queue_confirmed_request<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        service: ConfirmedService<'_>,
    ) -> Result<(), MmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Client(_)) {
            return Err(MmsRunnerError::UnexpectedState);
        }
        let maximum = self.client_framed_transmit_pdu_limit();
        let mut encoded = Vec::new();
        encode_bounded_confirmed_request(
            ConfirmedPdu { invoke_id, service },
            maximum,
            &mut encoded,
        )
        .map_err(|error| match error {
            SliceEncodeError::BufferTooSmall { .. } => MmsRunnerError::PduLimit(maximum),
            error @ SliceEncodeError::SizeOverflow => {
                MmsRunnerError::Client(AssociationError::Confirmed(ConfirmedError::BerSlice(error)))
            }
        })?;
        self.queue_client_encoded(invoke_id, deadline, &encoded)
    }

    /// Atomically registers and queues a typed MMS Identify request.
    ///
    /// # Errors
    ///
    /// Returns role/state, invoke-ID capacity, PDU limit, or lower queueing failures.
    pub fn queue_identify<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_confirmed_request(
            invoke_id,
            deadline,
            ConfirmedService {
                tag_number: 2,
                constructed: false,
                contents: &[],
            },
        )?;
        self.typed_operations
            .insert(invoke_id, TypedOperation::Identify);
        Ok(())
    }

    /// Queues one typed logical-device discovery page.
    ///
    /// `continue_after` must be the opaque marker returned by the preceding page.
    ///
    /// # Errors
    ///
    /// Returns identifier, role/state, invoke-ID capacity, PDU limit, or queueing failures.
    pub fn queue_logical_devices<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        continue_after: Option<&[u8]>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_name_list(
            invoke_id,
            deadline,
            GetNameListRequest {
                object_class: ObjectClass::Domain,
                object_scope: ObjectScope::VmdSpecific,
                continue_after,
            },
            TypedOperation::LogicalDevices,
        )
    }

    /// Queues one typed logical-node discovery page for an MMS domain/logical device.
    ///
    /// The request lists named variables. Response identifiers are mapped to the prefix preceding
    /// the first `$`, which is the provisional IEC 61850 logical-node mapping used by this crate.
    ///
    /// # Errors
    ///
    /// Returns identifier, role/state, invoke-ID capacity, PDU limit, or queueing failures.
    pub fn queue_logical_nodes<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        logical_device: &[u8],
        continue_after: Option<&[u8]>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_name_list(
            invoke_id,
            deadline,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::DomainSpecific(logical_device),
                continue_after,
            },
            TypedOperation::LogicalNodes,
        )
    }

    /// Queues one named-variable directory page in the selected MMS domain.
    ///
    /// Pass the preceding page's opaque `continue_after` marker unchanged. Unlike
    /// logical-node discovery, this operation retains complete MMS identifiers.
    /// It does not resolve IEC object references or query variable type metadata.
    ///
    /// # Errors
    ///
    /// Returns identifier, role/state, invoke-ID capacity, PDU limit or queueing errors.
    pub fn queue_variable_names<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        domain: &[u8],
        continue_after: Option<&[u8]>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_name_list(
            invoke_id,
            deadline,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::DomainSpecific(domain),
                continue_after,
            },
            TypedOperation::VariableNames,
        )
    }

    /// Atomically encodes, registers, and queues a typed MMS Read request.
    ///
    /// # Errors
    ///
    /// Returns variable/name/data limits, role/state, invoke-ID capacity, PDU limit, or queueing
    /// failures.
    pub fn queue_read<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        request: &ReadRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        let mut encoded = Vec::new();
        encode_bounded_read_request(
            invoke_id,
            request,
            limits,
            self.client_framed_transmit_pdu_limit(),
            &mut encoded,
        )
        .map_err(|error| self.client_variable_encode_error(error))?;
        self.queue_typed_encoded(invoke_id, deadline, &encoded, TypedOperation::Read)
    }

    /// Atomically encodes, registers, and queues a typed MMS Write request.
    ///
    /// # Errors
    ///
    /// Returns variable/name/data limits, count mismatch, role/state, invoke-ID capacity, PDU
    /// limit, or queueing failures.
    pub fn queue_write<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        request: &WriteRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        request
            .validate_selection_shapes(limits)
            .map_err(MmsRunnerError::VariableAccess)?;
        let mut encoded = Vec::new();
        encode_bounded_write_request(
            invoke_id,
            request,
            limits,
            self.client_framed_transmit_pdu_limit(),
            &mut encoded,
        )
        .map_err(|error| self.client_variable_encode_error(error))?;
        self.queue_typed_encoded(invoke_id, deadline, &encoded, TypedOperation::Write)
    }

    /// Queue DefineNamedVariableList with bounded per-member alternate access.
    /// Uses the codec's default variable limits and the negotiated PDU limit.
    /// This changes peer state and must never be automatically replayed.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or transmit-queue errors.
    pub fn queue_define_data_set<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        definition: &crate::variable_access::NamedVariableListWithAccess<'_>,
    ) -> Result<(), MmsRunnerError<E>> {
        let mut encoded = Vec::new();
        crate::variable_access::encode_bounded_define_named_variable_list_request(
            invoke_id,
            definition,
            self.client_framed_transmit_pdu_limit(),
            &mut encoded,
        )
        .map_err(|error| self.client_variable_encode_error(error))?;
        self.queue_typed_encoded(invoke_id, deadline, &encoded, TypedOperation::DefineDataSet)
    }

    /// Queue a name-based resolved type query with bounded request encoding.
    ///
    /// # Errors
    /// Returns codec, state, capacity or invoke-ID failures atomically.
    pub fn queue_variable_attributes<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        name: crate::variable_access::ObjectName<'_>,
        limits: crate::variable_access::type_description::TypeLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        let mut encoded = Vec::new();
        crate::variable_access::type_description::encode_bounded_request(
            invoke_id,
            name,
            limits,
            self.client_framed_transmit_pdu_limit(),
            &mut encoded,
        )
        .map_err(|error| self.client_variable_encode_error(error))?;
        self.queue_typed_encoded(
            invoke_id,
            deadline,
            &encoded,
            TypedOperation::VariableAttributes,
        )
    }

    /// Validate an owned resolved type before completing its invocation.
    ///
    /// # Errors
    /// Returns codec, limits, wrong operation/invoke ID or deadline failures.
    pub fn accept_variable_attributes<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: crate::variable_access::type_description::TypeLimits,
    ) -> Result<crate::variable_access::type_description::VariableAttributes, MmsRunnerError<E>>
    {
        self.require_pdu_len(data.len())?;
        let (id, attributes) =
            crate::variable_access::type_description::decode_response(data, limits)
                .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(id, TypedOperation::VariableAttributes)?;
        self.complete_typed(id, now)?;
        Ok(attributes)
    }

    /// Queue retrieval of a named data set's ordered members and deletion permission.
    /// Names use the codec's default limits; the PDU uses the negotiated limit.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or transmit-queue errors.
    pub fn queue_data_set_attributes<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        name: crate::variable_access::ObjectName<'_>,
    ) -> Result<(), MmsRunnerError<E>> {
        let mut encoded = Vec::new();
        crate::variable_access::encode_bounded_named_variable_list_attributes_request(
            invoke_id,
            name,
            self.client_framed_transmit_pdu_limit(),
            &mut encoded,
        )
        .map_err(|error| self.client_variable_encode_error(error))?;
        self.queue_typed_encoded(
            invoke_id,
            deadline,
            &encoded,
            TypedOperation::DataSetAttributes,
        )
    }

    /// Queue explicit or scope-based deletion, preserving the caller's exact selection.
    /// Uses default codec limits. This state-changing operation is never safe to auto-replay.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or transmit-queue errors.
    pub fn queue_delete_data_sets<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        request: &crate::variable_access::DeleteNamedVariableListRequest<'_>,
    ) -> Result<(), MmsRunnerError<E>> {
        let mut encoded = Vec::new();
        crate::variable_access::encode_bounded_delete_named_variable_list_request(
            invoke_id,
            request,
            self.client_framed_transmit_pdu_limit(),
            &mut encoded,
        )
        .map_err(|error| self.client_variable_encode_error(error))?;
        self.queue_typed_encoded(
            invoke_id,
            deadline,
            &encoded,
            TypedOperation::DeleteDataSets,
        )
    }

    /// Queue one page of named-variable-list names in the supplied MMS scope.
    /// Continuation is opaque; callers must bound the whole scan and reject cycles.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or transmit-queue errors.
    pub fn queue_data_set_names<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        scope: ObjectScope<'_>,
        continue_after: Option<&[u8]>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_name_list(
            invoke_id,
            deadline,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariableList,
                object_scope: scope,
                continue_after,
            },
            TypedOperation::DataSetNames,
        )
    }

    /// Validate a Define response before retiring its typed invoke ID.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or operation/deadline errors.
    pub fn accept_define_data_set<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<(), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let invoke_id = crate::variable_access::decode_define_named_variable_list_response(data)
            .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(invoke_id, TypedOperation::DefineDataSet)?;
        self.complete_typed(invoke_id, now)
    }

    /// Return ordered members, including alternate access, borrowing names from the response.
    /// The caller owns the response buffer; retaining this result keeps that buffer borrowed.
    /// Default codec limits and the negotiated PDU limit apply before completion.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or operation/deadline errors.
    pub fn accept_data_set_attributes<'a, E>(
        &mut self,
        data: &'a [u8],
        now: u64,
    ) -> Result<crate::variable_access::NamedVariableListAttributesWithAccess<'a>, MmsRunnerError<E>>
    {
        self.require_pdu_len(data.len())?;
        let (invoke_id, attributes) =
            crate::variable_access::decode_get_named_variable_list_attributes_response_with_access(
                data,
            )
            .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(invoke_id, TypedOperation::DataSetAttributes)?;
        self.complete_typed(invoke_id, now)?;
        Ok(attributes)
    }

    /// Return separate matched/deleted counters without assuming every match was deleted.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or operation/deadline errors.
    pub fn accept_delete_data_sets<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<crate::variable_access::DeleteNamedVariableListResponse, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let (invoke_id, counters) =
            crate::variable_access::decode_delete_named_variable_list_response(data)
                .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(invoke_id, TypedOperation::DeleteDataSets)?;
        self.complete_typed(invoke_id, now)?;
        Ok(counters)
    }

    /// Validate a data-set directory page and detach names from the receive buffer.
    ///
    /// # Errors
    /// Returns codec/limit, role/state, invoke-ID or operation/deadline errors.
    pub fn accept_data_set_names<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: NameListLimits,
    ) -> Result<NameListPage, MmsRunnerError<E>> {
        let (invoke_id, page) = self.decode_name_list(data, limits)?;
        self.require_typed_operation(invoke_id, TypedOperation::DataSetNames)?;
        let result = owned_name_list_page(&page.identifiers, page.more_follows)?;
        self.complete_typed(invoke_id, now)?;
        Ok(result)
    }

    /// Validates a generic client Confirmed-ResponsePDU and completes its invoke ID before deadline.
    ///
    /// The returned service borrows from `data`; callers may decode it with a service-specific codec.
    ///
    /// # Errors
    ///
    /// Returns role/state, malformed response, unknown invoke ID, or deadline failures.
    pub fn accept_confirmed_response<'a, E>(
        &mut self,
        data: &'a [u8],
        now: u64,
    ) -> Result<ConfirmedPdu<'a>, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        let response = decode_confirmed_response(data)
            .map_err(AssociationError::from)
            .map_err(MmsRunnerError::Client)?;
        if self.typed_operations.contains_key(&response.invoke_id) {
            return Err(MmsRunnerError::UnexpectedOperation);
        }
        client
            .complete_confirmed_at(response.invoke_id, now)
            .map_err(MmsRunnerError::Client)?;
        Ok(response)
    }

    /// Decodes a typed Identify response, validates its invoke ID/deadline, and returns owned data.
    ///
    /// Service-specific validation occurs before the outstanding request is retired.
    ///
    /// # Errors
    ///
    /// Returns role/state, PDU limit, malformed response, unknown invoke ID, or deadline failures.
    pub fn accept_identify_response<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<IdentifyResult, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        if !matches!(self.endpoint, Endpoint::Client(_)) {
            return Err(MmsRunnerError::UnexpectedState);
        }
        let (invoke_id, response) = decode_identify_response(data)
            .map_err(AssociationError::from)
            .map_err(MmsRunnerError::Client)?;
        self.require_typed_operation(invoke_id, TypedOperation::Identify)?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            unreachable!("client role checked above")
        };
        client
            .complete_confirmed_at(invoke_id, now)
            .map_err(MmsRunnerError::Client)?;
        self.typed_operations.remove(&invoke_id);
        Ok(IdentifyResult {
            vendor_name: response.vendor_name.to_vec(),
            model_name: response.model_name.to_vec(),
            revision: response.revision.to_vec(),
        })
    }

    /// Accepts one owned logical-device discovery page.
    ///
    /// # Errors
    ///
    /// Returns role/state, PDU/name limits, malformed pagination, operation mismatch, invoke-ID, or
    /// deadline failures.
    pub fn accept_logical_devices<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: NameListLimits,
    ) -> Result<NameListPage, MmsRunnerError<E>> {
        let (invoke_id, page) = self.decode_name_list(data, limits)?;
        self.require_typed_operation(invoke_id, TypedOperation::LogicalDevices)?;
        let result = owned_name_list_page(&page.identifiers, page.more_follows)?;
        self.complete_typed(invoke_id, now)?;
        Ok(result)
    }

    /// Accepts a variable directory page, preserving complete names and continuation bytes.
    ///
    /// The caller bounds overall enumeration and detects non-progressing pagination.
    /// This method validates one page before retiring its invoke ID, independently
    /// of logical-node discovery operations.
    ///
    /// # Errors
    ///
    /// Returns malformed pagination, name/PDU limits, operation/invoke-ID or deadline errors.
    pub fn accept_variable_names<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: NameListLimits,
    ) -> Result<NameListPage, MmsRunnerError<E>> {
        let (invoke_id, page) = self.decode_name_list(data, limits)?;
        self.require_typed_operation(invoke_id, TypedOperation::VariableNames)?;
        let result = owned_name_list_page(&page.identifiers, page.more_follows)?;
        self.complete_typed(invoke_id, now)?;
        Ok(result)
    }

    /// Accepts one owned logical-node discovery page.
    ///
    /// # Errors
    ///
    /// Returns role/state, PDU/name limits, malformed mapping/pagination, operation mismatch,
    /// invoke-ID, or deadline failures.
    pub fn accept_logical_nodes<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: NameListLimits,
    ) -> Result<LogicalNodePage, MmsRunnerError<E>> {
        let (invoke_id, page) = self.decode_name_list(data, limits)?;
        self.require_typed_operation(invoke_id, TypedOperation::LogicalNodes)?;
        let continue_after = continuation(&page.identifiers, page.more_follows)?;
        let mut logical_nodes = Vec::new();
        for identifier in &page.identifiers {
            let separator = identifier
                .iter()
                .position(|octet| *octet == b'$')
                .filter(|position| *position != 0)
                .ok_or(MmsRunnerError::InvalidLogicalNodeIdentifier)?;
            let logical_node = &identifier[..separator];
            if !logical_nodes
                .iter()
                .any(|existing: &Vec<u8>| existing.as_slice() == logical_node)
            {
                logical_nodes.push(logical_node.to_vec());
            }
        }
        self.complete_typed(invoke_id, now)?;
        Ok(LogicalNodePage {
            logical_nodes,
            continue_after,
        })
    }

    /// Decodes a typed Read response and returns fully owned ordered access results.
    ///
    /// # Errors
    ///
    /// Returns role/state, PDU/variable/data limits, operation mismatch, invoke-ID, or deadline
    /// failures.
    pub fn accept_read_response<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: VariableAccessLimits,
    ) -> Result<Vec<ReadResult>, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let (invoke_id, response) = decode_read_response_with_limits(data, limits)
            .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(invoke_id, TypedOperation::Read)?;
        let results = response
            .results
            .iter()
            .map(|result| match result {
                AccessResult::Failure(value) => ReadResult::Failure(*value),
                AccessResult::Success(value) => ReadResult::Success(owned_data(value)),
            })
            .collect();
        self.complete_typed(invoke_id, now)?;
        Ok(results)
    }

    /// Decodes a typed Write response and returns its ordered result vector.
    ///
    /// # Errors
    ///
    /// Returns role/state, PDU/result limits, operation mismatch, invoke-ID, or deadline failures.
    pub fn accept_write_response<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: VariableAccessLimits,
    ) -> Result<Vec<WriteResult>, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let (invoke_id, results) = decode_write_response_with_limits(data, limits)
            .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(invoke_id, TypedOperation::Write)?;
        self.complete_typed(invoke_id, now)?;
        Ok(results)
    }

    /// Dispatches one server Confirmed-RequestPDU and queues its response.
    ///
    /// Lower queue refusal retains the validated original response and incoming invocation.
    /// Inspect/retry/discard prepared_server_output explicitly; the handler must not be replayed.
    /// Application side effects remain committed. Upper input and new service admission wait
    /// while the response is retained. Size/codec/handler rejection stores no invalid packet.
    ///
    /// # Errors
    ///
    /// Returns role/state, codec/policy, handler, or lower queueing failures.
    pub fn dispatch_confirmed<E, H>(
        &mut self,
        data: &[u8],
        handler: &mut H,
    ) -> Result<(), MmsDispatchError<E, H::Error>>
    where
        H: ConfirmedServiceHandler,
    {
        if self.prepared_server_output.is_some() {
            return Err(MmsDispatchError::Runner(MmsRunnerError::UnexpectedState));
        }
        if data.len() > self.maximum_mms_pdu_len {
            return Err(MmsDispatchError::Runner(MmsRunnerError::PduLimit(
                self.maximum_mms_pdu_len,
            )));
        }
        let maximum = self.server_framed_transmit_pdu_limit();
        let Endpoint::Server { active, pending } = &mut self.endpoint else {
            return Err(MmsDispatchError::Runner(MmsRunnerError::UnexpectedState));
        };
        if self.conclude_pending != conclude::ConcludeState::Idle
            || pending.is_some()
            || active.state() != ServerState::Associated
        {
            return Err(MmsDispatchError::Runner(MmsRunnerError::UnexpectedState));
        }
        let (id, response) = active
            .prepare_confirmed(data, maximum, handler)
            .map_err(MmsDispatchError::Dispatch)?;
        if response.len() > maximum {
            active
                .complete_incoming(id)
                .map_err(|e| MmsDispatchError::Runner(MmsRunnerError::Server(e)))?;
            return Err(MmsDispatchError::Runner(MmsRunnerError::PduLimit(maximum)));
        }
        self.queue_prepared_response(id, response)
            .map_err(MmsDispatchError::Runner)
    }

    /// Dispatches a complete Confirmed-RequestPDU through a tracked full-PDU handler.
    /// Lower queue refusal retains the original response/error/reject and incoming slot.
    /// Retry the prepared output without calling the handler again.
    ///
    /// # Errors
    ///
    /// Returns role/state, codec/correlation/policy, handler, or bounded queueing failures.
    pub fn dispatch_confirmed_pdu<E, H>(
        &mut self,
        data: &[u8],
        handler: &mut H,
    ) -> Result<(), MmsDispatchError<E, H::Error>>
    where
        H: ConfirmedPduHandler,
    {
        if self.prepared_server_output.is_some() {
            return Err(MmsDispatchError::Runner(MmsRunnerError::UnexpectedState));
        }
        if data.len() > self.maximum_mms_pdu_len {
            return Err(MmsDispatchError::Runner(MmsRunnerError::PduLimit(
                self.maximum_mms_pdu_len,
            )));
        }
        let maximum = self.server_framed_transmit_pdu_limit();
        let Endpoint::Server { active, pending } = &mut self.endpoint else {
            return Err(MmsDispatchError::Runner(MmsRunnerError::UnexpectedState));
        };
        if self.conclude_pending != conclude::ConcludeState::Idle
            || pending.is_some()
            || active.state() != ServerState::Associated
        {
            return Err(MmsDispatchError::Runner(MmsRunnerError::UnexpectedState));
        }
        let (id, response) = active
            .prepare_confirmed_pdu(data, maximum, handler)
            .map_err(MmsDispatchError::Dispatch)?;
        if response.len() > maximum {
            active
                .complete_incoming(id)
                .map_err(|e| MmsDispatchError::Runner(MmsRunnerError::Server(e)))?;
            return Err(MmsDispatchError::Runner(MmsRunnerError::PduLimit(maximum)));
        }
        self.queue_prepared_response(id, response)
            .map_err(MmsDispatchError::Runner)
    }

    /// Expires and returns client requests whose deadlines are at or before `now`.
    ///
    /// # Errors
    ///
    /// Returns role or association-state failures.
    pub fn expire_confirmed<E>(&mut self, now: u64) -> Result<Vec<u32>, MmsRunnerError<E>> {
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        let expired = client
            .expire_confirmed(now)
            .map_err(MmsRunnerError::Client)?;
        for invoke_id in &expired {
            self.typed_operations.remove(invoke_id);
        }
        Ok(expired)
    }

    /// Locally cancels one outstanding client operation without sending an MMS Cancel PDU.
    ///
    /// This is suitable for cooperative caller cancellation. Protocol-level Cancel remains an
    /// explicit separate operation because peers may reject or race it.
    ///
    /// # Errors
    ///
    /// Returns role/state or unknown invoke-ID failures.
    pub fn cancel_operation<E>(&mut self, invoke_id: u32) -> Result<(), MmsRunnerError<E>> {
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        client
            .cancel_confirmed(invoke_id)
            .map_err(MmsRunnerError::Client)?;
        self.typed_operations.remove(&invoke_id);
        Ok(())
    }

    /// Applies request deadlines and returns deterministic typed expiration records.
    ///
    /// Generic confirmed requests have no retry classification. Typed Identify, discovery, and
    /// Read are read-only; Write is state-changing.
    ///
    /// # Errors
    ///
    /// Returns role or association-state failures.
    pub fn poll_timeouts<E>(
        &mut self,
        now: u64,
    ) -> Result<Vec<ExpiredOperation>, MmsRunnerError<E>> {
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        let expired = client
            .expire_confirmed(now)
            .map_err(MmsRunnerError::Client)?;
        Ok(expired
            .into_iter()
            .map(|invoke_id| ExpiredOperation {
                invoke_id,
                retry_class: self
                    .typed_operations
                    .remove(&invoke_id)
                    .map(TypedOperation::retry_class),
            })
            .collect())
    }

    fn queue_name_list<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        request: GetNameListRequest<'_>,
        operation: TypedOperation,
    ) -> Result<(), MmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Client(_)) {
            return Err(MmsRunnerError::UnexpectedState);
        }
        let maximum = self.client_framed_transmit_pdu_limit();
        let mut encoded = Vec::new();
        encode_bounded_get_name_list_request(invoke_id, request, maximum, &mut encoded).map_err(
            |error| match error {
                ServiceError::BerSlice(SliceEncodeError::BufferTooSmall { .. }) => {
                    MmsRunnerError::PduLimit(maximum)
                }
                error => MmsRunnerError::Service(error),
            },
        )?;
        self.queue_typed_encoded(invoke_id, deadline, &encoded, operation)
    }

    fn queue_typed_encoded<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        encoded: &[u8],
        operation: TypedOperation,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_client_encoded(invoke_id, deadline, encoded)?;
        self.typed_operations.insert(invoke_id, operation);
        Ok(())
    }

    fn queue_client_encoded<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        encoded: &[u8],
    ) -> Result<(), MmsRunnerError<E>> {
        self.require_client_transmit_len(encoded.len())?;
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        client
            .register_confirmed(invoke_id, deadline)
            .map_err(MmsRunnerError::Client)?;
        if let Err(error) = self.acse.queue_data(encoded) {
            let _ = client.cancel_confirmed(invoke_id);
            return Err(MmsRunnerError::Acse(error));
        }
        Ok(())
    }

    fn decode_name_list<'a, E>(
        &self,
        data: &'a [u8],
        limits: NameListLimits,
    ) -> Result<(u32, crate::services::GetNameListResponse<'a>), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        if !matches!(self.endpoint, Endpoint::Client(_)) {
            return Err(MmsRunnerError::UnexpectedState);
        }
        decode_get_name_list_response_with_limits(data, limits).map_err(MmsRunnerError::Service)
    }

    fn require_typed_operation<E>(
        &self,
        invoke_id: u32,
        expected: TypedOperation,
    ) -> Result<(), MmsRunnerError<E>> {
        if self.typed_operations.get(&invoke_id) == Some(&expected) {
            Ok(())
        } else {
            Err(MmsRunnerError::UnexpectedOperation)
        }
    }

    fn complete_typed<E>(&mut self, invoke_id: u32, now: u64) -> Result<(), MmsRunnerError<E>> {
        let Endpoint::Client(client) = &mut self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        client
            .complete_confirmed_at(invoke_id, now)
            .map_err(MmsRunnerError::Client)?;
        self.typed_operations.remove(&invoke_id);
        Ok(())
    }

    fn is_associated(&self) -> bool {
        if self.conclude_pending != conclude::ConcludeState::Idle {
            return false;
        }
        match &self.endpoint {
            Endpoint::Client(client) => client.state() == AssociationState::Associated,
            Endpoint::Server { active, .. } => active.state() == ServerState::Associated,
        }
    }

    fn clear_association(&mut self) {
        match &mut self.endpoint {
            Endpoint::Client(client) => client.cancel(),
            Endpoint::Server { active, pending } => {
                active.close();
                *pending = None;
            }
        }
        self.typed_operations.clear();
        self.prepared_server_output = None;
        self.conclude_pending = conclude::ConcludeState::Idle;
    }

    pub(crate) fn client_transmit_pdu_limit(&self) -> usize {
        let peer = match &self.endpoint {
            Endpoint::Client(client) => client.peer_receive_pdu_limit(),
            Endpoint::Server { .. } => None,
        };
        peer.map_or(self.maximum_mms_pdu_len, |peer| {
            self.maximum_mms_pdu_len.min(peer as usize)
        })
    }

    fn require_client_transmit_len<E>(&self, length: usize) -> Result<(), MmsRunnerError<E>> {
        let maximum = self.client_transmit_pdu_limit();
        if length > maximum {
            return Err(MmsRunnerError::PduLimit(maximum));
        }
        if self.is_associated() && !self.acse.data_fits_empty_transmit_queue(length) {
            return Err(MmsRunnerError::PduLimit(
                self.client_framed_transmit_pdu_limit(),
            ));
        }
        Ok(())
    }

    fn client_variable_encode_error<E>(&self, error: VariableAccessError) -> MmsRunnerError<E> {
        match error {
            VariableAccessError::BerSlice(SliceEncodeError::BufferTooSmall { .. }) => {
                MmsRunnerError::PduLimit(self.client_framed_transmit_pdu_limit())
            }
            error => MmsRunnerError::VariableAccess(error),
        }
    }

    fn require_pdu_len<E>(&self, length: usize) -> Result<(), MmsRunnerError<E>> {
        if length <= self.maximum_mms_pdu_len {
            Ok(())
        } else {
            Err(MmsRunnerError::PduLimit(self.maximum_mms_pdu_len))
        }
    }
}

fn sole_initiate<E>(
    values: &[OwnedExternal],
    data_context_identifier: i64,
) -> Result<&[u8], MmsRunnerError<E>> {
    let [value] = values else {
        return Err(MmsRunnerError::InvalidUserInformation);
    };
    if value.indirect_reference != Some(data_context_identifier) {
        return Err(MmsRunnerError::InvalidUserInformation);
    }
    Ok(&value.bytes)
}

fn owned_response(response: InitiateResponse<'_>) -> NegotiatedClientParameters {
    NegotiatedClientParameters {
        local_detail_called: response.local_detail_called,
        max_outstanding_calling: response.negotiated_max_outstanding_calling,
        max_outstanding_called: response.negotiated_max_outstanding_called,
        nesting_level: response.negotiated_nesting_level,
        version: response.negotiated_version,
        parameter_cbb_unused_bits: response.negotiated_parameter_cbb.unused_bits,
        parameter_cbb: response.negotiated_parameter_cbb.bytes.to_vec(),
        services_supported_unused_bits: response.services_supported_called.unused_bits,
        services_supported: response.services_supported_called.bytes.to_vec(),
    }
}

fn continuation<E>(
    identifiers: &[&[u8]],
    more_follows: bool,
) -> Result<Option<Vec<u8>>, MmsRunnerError<E>> {
    if more_follows {
        identifiers
            .last()
            .map(|identifier| identifier.to_vec())
            .ok_or(MmsRunnerError::InvalidPagination)
            .map(Some)
    } else {
        Ok(None)
    }
}

fn owned_name_list_page<E>(
    identifiers: &[&[u8]],
    more_follows: bool,
) -> Result<NameListPage, MmsRunnerError<E>> {
    Ok(NameListPage {
        identifiers: identifiers
            .iter()
            .map(|identifier| identifier.to_vec())
            .collect(),
        continue_after: continuation(identifiers, more_follows)?,
    })
}

impl OwnedData {
    /// Borrow this immediate node and child storage without allocating or recursively copying.
    /// Application-built trees still require Data/type validation before interpretation.
    /// The view borrows this value and cannot outlive or mutate it.
    pub fn borrow_data(&self) -> crate::data::BorrowedData<'_> {
        use crate::data::{BorrowedData as B, BorrowedDataValues};
        match self {
            Self::Array(values) => B::Array(BorrowedDataValues::from_runner(values)),
            Self::Structure(values) => B::Structure(BorrowedDataValues::from_runner(values)),
            Self::Boolean(value) => B::Boolean(*value),
            Self::Integer(value) => B::Integer(*value),
            Self::Unsigned(value) => B::Unsigned(*value),
            Self::Bcd(value) => B::Bcd(*value),
            Self::BitString { unused_bits, bytes } => B::BitString(crate::BitString {
                unused_bits: *unused_bits,
                bytes,
            }),
            Self::BooleanArray { unused_bits, bytes } => B::BooleanArray(crate::BitString {
                unused_bits: *unused_bits,
                bytes,
            }),
            Self::ObjectIdentifier(value) => B::ObjectIdentifier(value.as_borrowed()),
            Self::FloatingPoint(value) => B::FloatingPoint(value),
            Self::OctetString(value) => B::OctetString(value),
            Self::VisibleString(value) => B::VisibleString(value),
            Self::GeneralizedTime(value) => B::GeneralizedTime(value),
            Self::BinaryTime(value) => B::BinaryTime(value),
            Self::MmsString(value) => B::MmsString(value),
            Self::UtcTime(value) => B::UtcTime(value),
        }
    }
    /// Detach a validated borrowed Data tree. Impose depth/size bounds on manually built trees.
    pub fn from_borrowed(value: &Data<'_>) -> Self {
        owned_data(value)
    }

    /// Borrow the owned value for encoding or application inspection. Container descriptors are
    /// allocated; scalar payload bytes remain borrowed. This does not consume the stored result.
    pub fn as_borrowed(&self) -> Data<'_> {
        match self {
            Self::Array(v) => Data::Array(v.iter().map(Self::as_borrowed).collect()),
            Self::Structure(v) => Data::Structure(v.iter().map(Self::as_borrowed).collect()),
            Self::BitString { unused_bits, bytes } => Data::BitString(crate::BitString {
                unused_bits: *unused_bits,
                bytes,
            }),
            Self::BooleanArray { unused_bits, bytes } => Data::BooleanArray(crate::BitString {
                unused_bits: *unused_bits,
                bytes,
            }),
            Self::ObjectIdentifier(v) => Data::ObjectIdentifier(v.clone()),
            Self::Boolean(v) => Data::Boolean(*v),
            Self::Integer(v) => Data::Integer(*v),
            Self::Unsigned(v) => Data::Unsigned(*v),
            Self::Bcd(v) => Data::Bcd(*v),
            Self::FloatingPoint(v) => Data::FloatingPoint(v),
            Self::OctetString(v) => Data::OctetString(v),
            Self::VisibleString(v) => Data::VisibleString(v),
            Self::GeneralizedTime(v) => Data::GeneralizedTime(v),
            Self::BinaryTime(v) => Data::BinaryTime(v),
            Self::MmsString(v) => Data::MmsString(v),
            Self::UtcTime(v) => Data::UtcTime(v),
        }
    }
}

fn owned_data(value: &Data<'_>) -> OwnedData {
    OwnedData::from_core(crate::data::BorrowedData::from_owned(value))
}

pub(crate) fn try_copy_octets(value: &[u8]) -> Result<Vec<u8>, TryReserveError> {
    let mut owned = Vec::new();
    owned.try_reserve_exact(value.len())?;
    owned.extend_from_slice(value);
    Ok(owned)
}

fn try_own_children(
    values: crate::data::BorrowedDataValues<'_>,
) -> Result<Vec<OwnedData>, TryReserveError> {
    let mut children = Vec::new();
    children.try_reserve_exact(values.len())?;
    for value in values.iter() {
        children.push(OwnedData::try_from_core(value)?);
    }
    Ok(children)
}

impl OwnedData {
    /// Detach a validated caller-memory/wire Data tree directly, without intermediate
    /// allocated Data containers. Application-constructed trees require prior depth/size bounds.
    ///
    /// # Panics
    /// The allocator refused storage for the detached value.
    pub fn from_core(value: crate::data::BorrowedData<'_>) -> Self {
        Self::try_from_core(value).expect("MMS Data allocation failed")
    }

    pub(crate) fn try_from_core(
        value: crate::data::BorrowedData<'_>,
    ) -> Result<Self, TryReserveError> {
        use crate::data::BorrowedData;
        Ok(match value {
            BorrowedData::Array(values) => Self::Array(try_own_children(values)?),
            BorrowedData::Structure(values) => Self::Structure(try_own_children(values)?),
            BorrowedData::Boolean(value) => Self::Boolean(value),
            BorrowedData::BitString(value) => Self::BitString {
                unused_bits: value.unused_bits,
                bytes: try_copy_octets(value.bytes)?,
            },
            BorrowedData::Integer(value) => Self::Integer(value),
            BorrowedData::Unsigned(value) => Self::Unsigned(value),
            BorrowedData::FloatingPoint(value) => Self::FloatingPoint(try_copy_octets(value)?),
            BorrowedData::OctetString(value) => Self::OctetString(try_copy_octets(value)?),
            BorrowedData::VisibleString(value) => Self::VisibleString(try_copy_octets(value)?),
            BorrowedData::GeneralizedTime(value) => Self::GeneralizedTime(try_copy_octets(value)?),
            BorrowedData::BinaryTime(value) => Self::BinaryTime(try_copy_octets(value)?),
            BorrowedData::Bcd(value) => Self::Bcd(value),
            BorrowedData::BooleanArray(value) => Self::BooleanArray {
                unused_bits: value.unused_bits,
                bytes: try_copy_octets(value.bytes)?,
            },
            BorrowedData::ObjectIdentifier(value) => Self::ObjectIdentifier(value.try_to_owned()?),
            BorrowedData::MmsString(value) => Self::MmsString(try_copy_octets(value)?),
            BorrowedData::UtcTime(value) => Self::UtcTime(try_copy_octets(value)?),
        })
    }
}

#[cfg(test)]
#[path = "owned_tests.rs"]
mod tests;
