//! Owned sequential MMS client facade.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
use alloc::boxed::Box;
use alloc::vec::Vec;
mod abort;
/// Bounded online model traversal and owned metadata snapshots.
pub mod discovery;
/// Typed bounded access to individual unbuffered report-control attributes.
pub mod rcb;
mod services;
/// Nonblocking TCP bootstrap and explicitly bounded reconnect lifecycle.
#[cfg(feature = "std")]
pub mod tcp;
pub use services::{DataSetAttributes, FileEntry, OpenFile, ServiceResult};

use crate::connection::{
    ClientCloseError, ClientCloseStatus, ClientConnectError, ClientConnectStatus, MmsClientClose,
    MmsClientConnect, MmsConnection, MmsConnectionError, MmsPumpStatus,
};
#[cfg(feature = "std")]
use crate::connection::{ClientConnectOptions, StdMmsClientConnect};
#[cfg(feature = "std")]
use crate::runner::MmsRunner;
use crate::runner::{
    IdentifyResult, MmsEvent, MmsRunnerError, NegotiatedClientParameters, ReadResult,
};
use crate::variable_access::{
    ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
};
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};
#[cfg(feature = "std")]
use openiec61850_platform::{StdTcpStream, TcpError};
#[cfg(feature = "std")]
use std::net::SocketAddr;

/// Current application-visible lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmsClientState {
    /// Association establishment in progress.
    Connecting,
    /// Associated with no operation pending.
    Ready,
    /// One typed operation awaits a response.
    Busy,
    /// Release and transport shutdown in progress.
    Closing,
    /// ACSE Abort and transport output draining are in progress.
    Aborting,
    /// ACSE Abort output, transport close records and peer EOF completed.
    Aborted,
    /// Locally dropped without protocol shutdown.
    Disconnected,
    /// Closed successfully.
    Closed,
    /// Failed; the transport has been dropped.
    Failed,
}
/// Owned outcome of one poll.
pub enum MmsClientEvent {
    /// Bytes or a protocol transition progressed.
    Progress,
    /// No direction can progress yet.
    WouldBlock,
    /// Negotiated parameters are now available and operations can be queued.
    Associated,
    /// Identify completed.
    Identified {
        /// Assigned invocation ID.
        invoke_id: u32,
        /// Owned identity.
        result: IdentifyResult,
    },
    /// Read completed, preserving ordered per-item successes and failures.
    Read {
        /// Assigned invocation ID.
        invoke_id: u32,
        /// Owned ordered results.
        results: Vec<ReadResult>,
    },
    /// One URCB attribute read; access errors remain non-terminal results.
    UrcbRead {
        /// Correlated invocation ID.
        invoke_id: u32,
        /// Requested attribute.
        attribute: rcb::UrcbAttribute,
        /// Owned typed value or peer data-access error code.
        result: Result<rcb::UrcbValue, i64>,
    },
    /// Write completed; per-item failures do not close the association.
    Write {
        /// Assigned invocation ID.
        invoke_id: u32,
        /// Ordered results.
        results: Vec<WriteResult>,
    },
    /// Unsolicited report; pending request or Conclude state/deadline is unchanged.
    InformationReport(crate::variable_access::information_report::OwnedInformationReport),
    /// Reverse source request during explicit upload. Respond before polling again.
    FileSourceRequest {
        /// Peer invocation ID, independent of the initiating request ID.
        invoke_id: u32,
        /// Bounded owned request.
        request: crate::file_service::FileSourceRequest,
    },
    /// Discovery, data-set or file operation completed with an owned result.
    Service {
        /// Assigned invocation ID.
        invoke_id: u32,
        /// Validated service result.
        result: ServiceResult,
    },
    /// Peer completed or rejected the pending request; the association remains usable.
    Negative {
        /// Correlated invocation ID.
        invoke_id: u32,
        /// Owned service error or confirmed-request rejection.
        result: crate::runner::NegativeResponse,
    },
    /// Peer declined ACSE release; the client is Ready again.
    CloseRefused,
    /// Peer refused MMS Conclude; the same connection is Ready with unchanged invoke IDs.
    ConcludeRefused(crate::error_pdu::OwnedServiceError),
    /// Abort output/transport close records drained and peer EOF observed; no ACSE acknowledgement.
    Aborted,
    /// Explicit local drop; no protocol shutdown was performed.
    Disconnected,
    /// Normal release, write shutdown and peer EOF completed.
    Closed,
}
impl core::fmt::Debug for MmsClientEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Progress => f.write_str("Progress"),
            Self::WouldBlock => f.write_str("WouldBlock"),
            Self::Associated => f.write_str("Associated"),
            Self::Identified { invoke_id, .. } => f
                .debug_struct("Identified")
                .field("invoke_id", invoke_id)
                .field("result", &"[REDACTED]")
                .finish(),
            Self::Read { invoke_id, results } => f
                .debug_struct("Read")
                .field("invoke_id", invoke_id)
                .field("result_count", &results.len())
                .field("results", &"[REDACTED]")
                .finish(),
            Self::UrcbRead {
                invoke_id,
                attribute,
                result,
            } => f
                .debug_struct("UrcbRead")
                .field("invoke_id", invoke_id)
                .field("attribute", attribute)
                .field("result", &result.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Write { invoke_id, results } => f
                .debug_struct("Write")
                .field("invoke_id", invoke_id)
                .field("results", results)
                .finish(),
            Self::InformationReport(report) => {
                f.debug_tuple("InformationReport").field(report).finish()
            }
            Self::FileSourceRequest { invoke_id, request } => f
                .debug_struct("FileSourceRequest")
                .field("invoke_id", invoke_id)
                .field("request", request)
                .finish(),
            Self::Service { invoke_id, result } => f
                .debug_struct("Service")
                .field("invoke_id", invoke_id)
                .field("result", result)
                .finish(),
            Self::Negative { invoke_id, result } => f
                .debug_struct("Negative")
                .field("invoke_id", invoke_id)
                .field("result", result)
                .finish(),
            Self::CloseRefused => f.write_str("CloseRefused"),
            Self::ConcludeRefused(error) => f.debug_tuple("ConcludeRefused").field(error).finish(),
            Self::Aborted => f.write_str("Aborted"),
            Self::Disconnected => f.write_str("Disconnected"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}
/// Queue errors preserve state; poll errors drop the transport and are terminal.
pub enum MmsClientError<E> {
    /// Operation requires another lifecycle state.
    NotReady(MmsClientState),
    /// Complete the pending operation before issuing another or closing.
    Busy,
    /// The monotonic invocation-ID space was exhausted; IDs are never reused.
    InvokeIdsExhausted,
    /// The caller stopped I/O.
    Stopped(OperationStop),
    /// A request deadline elapsed; a possibly delivered operation is never replayed.
    RequestTimeout(u32),
    /// Association establishment failure.
    Connect(ClientConnectError<E>),
    /// Close failure.
    Close(ClientCloseError<E>),
    /// Transport/framing failure.
    Connection(MmsConnectionError<E>),
    /// Typed request encoding or response validation failed.
    Protocol(MmsRunnerError<E>),
    /// URCB request validation or typed response validation failed.
    ReportControl(rcb::RcbError),
    /// Explicit variable/value count disagreed with the response.
    ResultCount {
        /// Expected result count.
        expected: usize,
        /// Observed result count.
        actual: usize,
    },
    /// EOF or an event unrelated to the expected operation.
    Unexpected(Box<MmsPumpStatus>),
    /// Previous poll failed; no further I/O is performed.
    AlreadyFailed,
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for MmsClientError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotReady(value_0) => f.debug_tuple("NotReady").field(value_0).finish(),
            Self::Busy => f.write_str("Busy"),
            Self::InvokeIdsExhausted => f.write_str("InvokeIdsExhausted"),
            Self::Stopped(value_0) => f.debug_tuple("Stopped").field(value_0).finish(),
            Self::RequestTimeout(value_0) => {
                f.debug_tuple("RequestTimeout").field(value_0).finish()
            }
            Self::Connect(value_0) => f.debug_tuple("Connect").field(value_0).finish(),
            Self::Close(value_0) => f.debug_tuple("Close").field(value_0).finish(),
            Self::Connection(value_0) => f.debug_tuple("Connection").field(value_0).finish(),
            Self::Protocol(value_0) => f.debug_tuple("Protocol").field(value_0).finish(),
            Self::ReportControl(value_0) => f.debug_tuple("ReportControl").field(value_0).finish(),
            Self::ResultCount { expected, actual } => f
                .debug_struct("ResultCount")
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            Self::Unexpected(_) => f.debug_tuple("Unexpected").field(&"[REDACTED]").finish(),
            Self::AlreadyFailed => f.write_str("AlreadyFailed"),
        }
    }
}

impl<E: Display> Display for MmsClientError<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady(state) => write!(f, "MMS client is not ready: {state:?}"),
            Self::Busy => f.write_str("MMS client has a pending operation"),
            Self::InvokeIdsExhausted => f.write_str("MMS client invocation IDs exhausted"),
            Self::ReportControl(error) => write!(f, "{error}"),
            Self::Stopped(stop) => write!(f, "MMS client stopped: {stop}"),
            Self::RequestTimeout(id) => write!(f, "MMS request {id} deadline elapsed"),
            Self::Connect(error) => write!(f, "{error}"),
            Self::Close(error) => write!(f, "{error}"),
            Self::Connection(error) => write!(f, "{error}"),
            Self::Protocol(error) => write!(f, "{error}"),
            Self::ResultCount { expected, actual } => {
                write!(f, "expected {expected} MMS results, received {actual}")
            }
            Self::Unexpected(_) => f.write_str("unexpected MMS client status"),
            Self::AlreadyFailed => f.write_str("MMS client already failed"),
        }
    }
}
impl<E: Error + 'static> Error for MmsClientError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ReportControl(error) => Some(error),
            Self::Stopped(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Close(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Protocol(error) => Some(error),
            _ => None,
        }
    }
}
enum State<S> {
    Connecting(Box<MmsClientConnect<S>>),
    Active(Box<MmsConnection<S>>),
    Closing(Box<MmsClientClose<S>>),
    Aborting(Box<abort::AbortClose<S>>),
    Aborted,
    Disconnected,
    Closed,
    Failed,
}
#[derive(Clone, Copy)]
enum Operation {
    Identify,
    Service(services::ServiceOperation),
    UrcbRead(rcb::UrcbAttribute),
    Read {
        limits: VariableAccessLimits,
        count: Option<usize>,
    },
    Write {
        limits: VariableAccessLimits,
        count: usize,
    },
}
#[derive(Clone, Copy)]
struct Pending {
    id: u32,
    deadline: u64,
    operation: Operation,
}

/// One owned client for establishment, sequential Identify/Read/Write and close.
///
/// The caller configures a fresh runner and polls with a monotonic clock/context.
/// The facade assigns non-reused IDs and owns response correlation and decoding.
/// At most one request is pending, even if the peer negotiates more. Queue validation
/// failures preserve Ready; any poll failure drops the stream and forbids further I/O.
/// No automatic retries, reconnects or service replay are performed. Unsolicited reports
/// require explicit opt-in and are delivered directly with bounded ownership.
/// Per-item failures and correlated ConfirmedError/confirmed-request Reject PDUs are results.
/// Uncorrelated or unsupported PDU categories fail explicitly during validation. This is a bounded MMS subset, not a complete IED API.
pub struct MmsClient<S> {
    pub(crate) identity: crate::ied::ClientIdentity<()>,
    state: State<S>,
    pending: Option<Pending>,
    next_id: Option<u32>,
    reverse_file: Option<(u32, u32)>,
    negotiated: Option<NegotiatedClientParameters>,
    report_limits: Option<crate::variable_access::information_report::InformationReportLimits>,
}
impl<S: ByteStream> MmsClient<S> {
    /// Takes ownership of an association-establishment driver without performing I/O.
    #[must_use]
    pub fn new(connecting: MmsClientConnect<S>) -> Self {
        Self::with_state(State::Connecting(Box::new(connecting)))
    }
    /// Construct a transport-free disconnected client. It owns no driver and performs no I/O;
    /// useful as an inert placeholder during explicit owner transfer. Cannot establish/replay.
    #[must_use]
    pub fn disconnected() -> Self {
        Self::with_state(State::Disconnected)
    }
    fn with_state(state: State<S>) -> Self {
        Self {
            identity: crate::ied::ClientIdentity::new(()),
            state,
            pending: None,
            next_id: Some(1),
            reverse_file: None,
            negotiated: None,
            report_limits: None,
        }
    }
    /// Returns the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> MmsClientState {
        match &self.state {
            State::Connecting(_) => MmsClientState::Connecting,
            State::Active(_) if self.pending.is_some() => MmsClientState::Busy,
            State::Active(_) => MmsClientState::Ready,
            State::Closing(_) => MmsClientState::Closing,
            State::Aborting(_) => MmsClientState::Aborting,
            State::Aborted => MmsClientState::Aborted,
            State::Disconnected => MmsClientState::Disconnected,
            State::Closed => MmsClientState::Closed,
            State::Failed => MmsClientState::Failed,
        }
    }
    /// Inspect the active transport, including validated TLS channel metadata.
    /// Returns None during establishment, closing and terminal states.
    #[must_use]
    pub fn transport(&self) -> Option<&S> {
        match &self.state {
            State::Active(connection) => Some(connection.stream()),
            _ => None,
        }
    }

    pub(crate) fn readiness_transport(&self) -> Option<&S> {
        match &self.state {
            State::Connecting(connect) => connect.stream(),
            State::Closing(close) => close.stream(),
            State::Aborting(abort) => Some(abort.stream()),
            _ => self.transport(),
        }
    }

    /// Last successful negotiation, retained for diagnostics after close/failure.
    #[must_use]
    pub const fn negotiated(&self) -> Option<&NegotiatedClientParameters> {
        self.negotiated.as_ref()
    }

    /// Current unsolicited-report bounds, if delivery has been explicitly enabled.
    pub const fn information_report_limits(
        &self,
    ) -> Option<crate::variable_access::information_report::InformationReportLimits> {
        self.report_limits
    }

    /// Opt into bounded unsolicited report delivery, one owned event per poll.
    /// No internal callback or unbounded report queue is created. Application queues need
    /// their own byte/count bounds. Delivery continues while awaiting Conclude, ending
    /// at its positive response. RCB subscription and report semantics are separate.
    ///
    /// # Errors
    /// Requires Ready; a pending operation prevents changing receive limits.
    pub fn enable_information_reports(
        &mut self,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<(), MmsClientError<S::Error>> {
        self.active()?;
        self.report_limits = Some(limits);
        Ok(())
    }

    /// Queues Identify with an absolute request deadline and returns its assigned ID.
    ///
    /// # Errors
    /// Busy/state/ID/encoding/queue failures preserve the current connection.
    pub fn identify(&mut self, deadline: u64) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_identify(id, deadline)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(id, deadline, Operation::Identify))
    }
    /// Queues a bounded Read; request names and paths are encoded before returning.
    ///
    /// # Errors
    /// Busy/state/ID/encoding/queue failures preserve the current connection.
    pub fn read(
        &mut self,
        request: &ReadRequest<'_>,
        limits: VariableAccessLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_read(id, deadline, request, limits)
            .map_err(MmsClientError::Protocol)?;
        let count = match &request.variables {
            VariableAccess::ListOfVariables(values) => Some(values.len()),
            VariableAccess::ListOfVariableSpecifications(values) => Some(values.len()),
            VariableAccess::VariableListName(_) => None,
        };
        Ok(self.register(id, deadline, Operation::Read { limits, count }))
    }
    /// Queues a bounded Write. An ambiguous delivery/timeout must never be replayed automatically.
    ///
    /// # Errors
    /// Busy/state/ID/encoding/queue failures preserve the current connection.
    pub fn write(
        &mut self,
        request: &WriteRequest<'_>,
        limits: VariableAccessLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_write(id, deadline, request, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            Operation::Write {
                limits,
                count: request.values.len(),
            },
        ))
    }
    /// Begins normal ACSE release and transport close under a fixed absolute deadline.
    ///
    /// # Errors
    /// Busy or non-ready calls preserve the client; complete the pending operation first.
    pub fn close(&mut self, deadline: u64) -> Result<(), MmsClientError<S::Error>> {
        self.active()?;
        let State::Active(connection) = core::mem::replace(&mut self.state, State::Failed) else {
            unreachable!("validated state");
        };
        self.state = State::Closing(Box::new(MmsClientClose::new(*connection, deadline)));
        Ok(())
    }
    /// Begins MMS Conclude, ACSE release and transport close with one fixed deadline.
    ///
    /// After positive Conclude, service cannot resume even if ACSE release is refused.
    /// A valid Conclude refusal restores Ready and delivers its owned ServiceError.
    /// Enabled reports in flight are delivered before the Conclude response without
    /// extending the deadline. Malformed input, disabled/late reports, collisions, timeout and
    /// cancellation drop the transport without retry or fallback to direct release.
    /// `close` retains the existing direct ACSE release behavior.
    ///
    /// # Errors
    /// Busy/non-ready calls preserve the client. The operation owns the transport
    /// once accepted; subsequent poll failures are terminal.
    pub fn conclude_and_close(&mut self, deadline: u64) -> Result<(), MmsClientError<S::Error>> {
        self.active()?;
        let State::Active(connection) = core::mem::replace(&mut self.state, State::Failed) else {
            unreachable!("validated state");
        };
        let closing = match self.report_limits {
            Some(limits) => {
                MmsClientClose::with_conclude_and_reports(*connection, deadline, limits)
            }
            None => MmsClientClose::with_conclude(*connection, deadline),
        };
        self.state = State::Closing(Box::new(closing));
        Ok(())
    }

    /// Polls at most one connection/close/establishment step and delivers an owned result.
    /// Deadlines are absolute and use the same clock domain as now.
    ///
    /// # Errors
    /// Every error is terminal and drops the transport. Queue-method errors are nonterminal.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
        self.poll_observed(context, now, &mut false)
    }
    pub(crate) fn poll_observed(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
        transmitted: &mut bool,
    ) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
        *transmitted = false;
        if matches!(self.state, State::Aborted) {
            return Ok(MmsClientEvent::Aborted);
        }
        if matches!(self.state, State::Disconnected) {
            return Ok(MmsClientEvent::Disconnected);
        }
        if matches!(self.state, State::Closed) {
            return Ok(MmsClientEvent::Closed);
        }
        if matches!(self.state, State::Failed) {
            return Err(MmsClientError::AlreadyFailed);
        }
        let result = if let Err(error) = context.checkpoint() {
            Err(MmsClientError::Stopped(error))
        } else if let Some(pending) = self.pending
            && now >= pending.deadline
        {
            Err(MmsClientError::RequestTimeout(pending.id))
        } else if self.reverse_file.is_some() {
            return Err(MmsClientError::Busy);
        } else {
            self.poll_active(context, now, transmitted)
        };
        if result.is_err() {
            self.state = State::Failed;
            self.pending = None;
            self.reverse_file = None;
        }
        result
    }
    fn active(&mut self) -> Result<&mut MmsConnection<S>, MmsClientError<S::Error>> {
        if self.pending.is_some() {
            return Err(MmsClientError::Busy);
        }
        let current = self.state();
        match &mut self.state {
            State::Active(connection) => Ok(connection),
            _ => Err(MmsClientError::NotReady(current)),
        }
    }
    fn available_id(&mut self) -> Result<u32, MmsClientError<S::Error>> {
        self.active()?;
        self.next_id.ok_or(MmsClientError::InvokeIdsExhausted)
    }
    fn register(&mut self, id: u32, deadline: u64, operation: Operation) -> u32 {
        self.next_id = id.checked_add(1);
        self.pending = Some(Pending {
            id,
            deadline,
            operation,
        });
        id
    }
    #[allow(
        clippy::too_many_lines,
        reason = "one exhaustive lifecycle transition table keeps terminal ownership visible"
    )]
    fn poll_active(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
        transmitted: &mut bool,
    ) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
        match &mut self.state {
            State::Connecting(connecting) => match connecting
                .poll(context, now)
                .map_err(MmsClientError::Connect)?
            {
                ClientConnectStatus::Progress => Ok(MmsClientEvent::Progress),
                ClientConnectStatus::WouldBlock => Ok(MmsClientEvent::WouldBlock),
                ClientConnectStatus::Associated => {
                    let (connection, parameters) = connecting
                        .take_associated_connection()
                        .ok_or(MmsClientError::NotReady(MmsClientState::Connecting))?;
                    self.negotiated = Some(parameters);
                    self.state = State::Active(Box::new(connection));
                    Ok(MmsClientEvent::Associated)
                }
            },
            State::Aborting(aborting) => {
                let event = aborting.poll(context, now)?;
                if matches!(event, MmsClientEvent::Aborted) {
                    self.state = State::Aborted;
                }
                Ok(event)
            }
            State::Closing(closing) => {
                match closing.poll(context, now).map_err(MmsClientError::Close)? {
                    ClientCloseStatus::Progress => Ok(MmsClientEvent::Progress),
                    ClientCloseStatus::WouldBlock => Ok(MmsClientEvent::WouldBlock),
                    ClientCloseStatus::InformationReport(report) => {
                        Ok(MmsClientEvent::InformationReport(report))
                    }
                    ClientCloseStatus::Closed => {
                        self.state = State::Closed;
                        Ok(MmsClientEvent::Closed)
                    }
                    ClientCloseStatus::ConcludeRefused => {
                        let (connection, error) = closing
                            .take_conclude_refusal()
                            .expect("owned Conclude refusal");
                        self.state = State::Active(Box::new(connection));
                        Ok(MmsClientEvent::ConcludeRefused(error))
                    }
                    ClientCloseStatus::Refused => {
                        let connection = closing
                            .take_refused_connection()
                            .expect("owned refused close");
                        self.state = State::Active(Box::new(connection));
                        Ok(MmsClientEvent::CloseRefused)
                    }
                }
            }
            State::Active(connection) => {
                let status = connection
                    .pump_observed(context, now, transmitted)
                    .map_err(|error| {
                        if let Some(stop) = error.operation_stop() {
                            MmsClientError::Stopped(stop)
                        } else {
                            MmsClientError::Connection(error)
                        }
                    })?;
                match status {
                    MmsPumpStatus::Progress => Ok(MmsClientEvent::Progress),
                    MmsPumpStatus::WouldBlock => Ok(MmsClientEvent::WouldBlock),
                    MmsPumpStatus::Event(MmsEvent::Data(data))
                        if data.first() == Some(&0xa3) && self.report_limits.is_some() =>
                    {
                        let report = crate::variable_access::information_report::OwnedInformationReport::decode(
                            &data, self.report_limits.expect("enabled report limits")
                        ).map_err(|error| MmsClientError::Protocol(MmsRunnerError::VariableAccess(error)))?;
                        Ok(MmsClientEvent::InformationReport(report))
                    }
                    MmsPumpStatus::Event(MmsEvent::Data(data))
                        if data.first() == Some(&0xa0)
                            && matches!(
                                self.pending.map(|p| p.operation),
                                Some(Operation::Service(services::ServiceOperation::ObtainFile(
                                    _
                                )))
                            ) =>
                    {
                        let Some(Pending {
                            operation:
                                Operation::Service(services::ServiceOperation::ObtainFile(limits)),
                            ..
                        }) = self.pending
                        else {
                            unreachable!()
                        };
                        let (invoke_id, request) =
                            crate::file_service::decode_file_source_request(&data, limits)
                                .map_err(|e| MmsClientError::Protocol(MmsRunnerError::File(e)))?;
                        let kind = match &request {
                            crate::file_service::FileSourceRequest::Open { .. } => 72,
                            crate::file_service::FileSourceRequest::Read(_) => 73,
                            crate::file_service::FileSourceRequest::Close(_) => 74,
                        };
                        self.reverse_file = Some((invoke_id, kind));
                        Ok(MmsClientEvent::FileSourceRequest { invoke_id, request })
                    }
                    MmsPumpStatus::Event(MmsEvent::Data(data)) if self.pending.is_some() => {
                        let pending = self.pending.expect("pending operation");
                        let event = accept_response(connection, pending, &data, now)?;
                        self.pending = None;
                        Ok(event)
                    }
                    other => Err(MmsClientError::Unexpected(Box::new(other))),
                }
            }
            _ => unreachable!("terminal states checked"),
        }
    }
}
fn accept_response<S: ByteStream>(
    connection: &mut MmsConnection<S>,
    pending: Pending,
    data: &[u8],
    now: u64,
) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
    let invoke_id = pending.id;
    if matches!(data.first(), Some(0xa2 | 0xa4)) {
        let (id, result) = connection
            .runner_mut()
            .accept_negative_response(data, now)
            .map_err(MmsClientError::Protocol)?;
        if id != invoke_id {
            return Err(MmsClientError::Protocol(
                MmsRunnerError::UnexpectedOperation,
            ));
        }
        return Ok(MmsClientEvent::Negative { invoke_id, result });
    }
    match pending.operation {
        Operation::UrcbRead(attribute) => rcb::accept(connection, invoke_id, attribute, data, now),
        Operation::Service(operation) => {
            services::accept(connection, invoke_id, operation, data, now)
        }
        Operation::Identify => Ok(MmsClientEvent::Identified {
            invoke_id,
            result: connection
                .runner_mut()
                .accept_identify_response(data, now)
                .map_err(MmsClientError::Protocol)?,
        }),
        Operation::Read { limits, count } => {
            let results = connection
                .runner_mut()
                .accept_read_response(data, now, limits)
                .map_err(MmsClientError::Protocol)?;
            if let Some(expected) = count {
                check_count(expected, results.len())?;
            }
            Ok(MmsClientEvent::Read { invoke_id, results })
        }
        Operation::Write { limits, count } => {
            let results = connection
                .runner_mut()
                .accept_write_response(data, now, limits)
                .map_err(MmsClientError::Protocol)?;
            check_count(count, results.len())?;
            Ok(MmsClientEvent::Write { invoke_id, results })
        }
    }
}
fn check_count<E>(expected: usize, actual: usize) -> Result<(), MmsClientError<E>> {
    if expected == actual {
        Ok(())
    } else {
        Err(MmsClientError::ResultCount { expected, actual })
    }
}
/// Standard TCP sequential client.
#[cfg(feature = "std")]
pub type StdMmsClient = MmsClient<StdTcpStream>;
#[cfg(feature = "std")]
impl MmsClient<StdTcpStream> {
    /// Starts bounded TCP bootstrap and owns the subsequent association lifecycle.
    ///
    /// # Errors
    /// Returns configuration, deadline/cancellation or TCP failure before creating the client.
    pub fn connect(
        remote: SocketAddr,
        context: OperationContext<'_>,
        runner: MmsRunner,
        options: ClientConnectOptions<'_>,
    ) -> Result<Self, MmsClientError<TcpError>> {
        StdMmsClientConnect::connect(remote, context, runner, options)
            .map(Self::new)
            .map_err(MmsClientError::Connect)
    }
}
