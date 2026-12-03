//! Owned client COTP/ACSE/MMS association establishment.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
use super::{MmsConnection, MmsConnectionError, MmsPumpStatus};
use crate::runner::{MmsEvent, MmsRunner, MmsRunnerError, NegotiatedClientParameters};
use alloc::boxed::Box;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};
#[cfg(feature = "std")]
use openiec61850_platform::{StdTcpStream, TcpError};
#[cfg(feature = "std")]
use std::net::SocketAddr;

/// COTP proposal copied into the runner before any network I/O.
#[derive(Clone, Copy, Debug)]
pub struct ClientConnectOptions<'a> {
    /// Optional calling TSAP.
    pub calling_tsap: Option<&'a [u8]>,
    /// Optional called TSAP.
    pub called_tsap: Option<&'a [u8]>,
    /// Standard class-0 TPDU-size exponent, or the RFC 1006 default if absent.
    pub tpdu_size_exponent: Option<u8>,
}
impl Default for ClientConnectOptions<'_> {
    fn default() -> Self {
        Self {
            calling_tsap: None,
            called_tsap: None,
            tpdu_size_exponent: Some(8),
        }
    }
}

/// Outcome of one bounded association poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientConnectStatus {
    /// At least one byte or protocol transition progressed.
    Progress,
    /// No direction can currently progress.
    WouldBlock,
    /// Negotiation succeeded; retrieve the connection and owned parameters once.
    Associated,
}

/// Failed connection establishment. Any retained connection is dropped first.
pub enum ClientConnectError<E> {
    /// Cancellation or deadline.
    Stopped(OperationStop),
    /// Invalid runner role/state or COTP proposal.
    Configure(MmsRunnerError<E>),
    /// TCP bootstrap failure.
    Transport(E),
    /// Association, framing or transport I/O failure.
    Connection(MmsConnectionError<E>),
    /// The peer explicitly rejected the ACSE association.
    Rejected,
    /// EOF or an unrelated event before association completed.
    Unexpected(Box<MmsPumpStatus>),
    /// The driver previously failed; no further I/O is performed.
    AlreadyFailed,
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for ClientConnectError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stopped(value_0) => f.debug_tuple("Stopped").field(value_0).finish(),
            Self::Configure(value_0) => f.debug_tuple("Configure").field(value_0).finish(),
            Self::Transport(_) => f.debug_tuple("Transport").field(&"[REDACTED]").finish(),
            Self::Connection(value_0) => f.debug_tuple("Connection").field(value_0).finish(),
            Self::Rejected => f.write_str("Rejected"),
            Self::Unexpected(_) => f.debug_tuple("Unexpected").field(&"[REDACTED]").finish(),
            Self::AlreadyFailed => f.write_str("AlreadyFailed"),
        }
    }
}

impl<E: Display> Display for ClientConnectError<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped(stop) => write!(f, "MMS connect stopped: {stop}"),
            Self::Configure(error) => write!(f, "MMS connect configuration failed: {error}"),
            Self::Transport(_) => f.write_str("MMS TCP connect failed"),
            Self::Connection(error) => write!(f, "MMS association failed: {error}"),
            Self::Rejected => f.write_str("MMS association rejected by peer"),
            Self::Unexpected(_) => f.write_str("unexpected MMS connect status"),
            Self::AlreadyFailed => f.write_str("MMS connect already failed"),
        }
    }
}
impl<E: Error + 'static> Error for ClientConnectError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Stopped(stop) => Some(stop),
            Self::Configure(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::Connection(error) => Some(error),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Connecting,
    Associated,
    Failed,
}

/// Owns a transport while a fresh initiating runner completes COTP/ACSE/MMS.
///
/// Construct the runner with explicit stack limits, capabilities and Initiate deadline.
/// This driver queues COTP CR, then performs at most one connection pump per poll.
/// No service requests are sent. Parameters and the connection become available together
/// only after successful ACSE and MMS negotiation. Failure, cancellation or dropping an
/// unfinished driver drops its transport; no reconnect, retry or plaintext fallback occurs.
///
/// The caller supplies a monotonic now value in the same domain as all deadlines.
/// TCP bootstrap is bounded-blocking; subsequent negotiation polls are non-blocking.
/// Event-loop adapters may instead supply an already connected ByteStream via new.
pub struct MmsClientConnect<S> {
    connection: Option<MmsConnection<S>>,
    negotiated: Option<NegotiatedClientParameters>,
    deadline_ms: u64,
    phase: Phase,
}
impl<S: ByteStream> MmsClientConnect<S> {
    pub(crate) fn stream(&self) -> Option<&S> {
        self.connection.as_ref().map(MmsConnection::stream)
    }

    /// Takes an already connected stream and a fresh, not-yet-started client runner.
    /// Queues CR without socket I/O; selectors are copied before returning.
    ///
    /// # Errors
    ///
    /// Invalid role/state/proposal or queue limits drop the supplied stream.
    pub fn new(
        stream: S,
        mut runner: MmsRunner,
        options: ClientConnectOptions<'_>,
        deadline_ms: u64,
    ) -> Result<Self, ClientConnectError<S::Error>> {
        runner
            .begin(
                options.calling_tsap,
                options.called_tsap,
                options.tpdu_size_exponent,
            )
            .map_err(ClientConnectError::Configure)?;
        Ok(Self::prepared(stream, runner, deadline_ms))
    }

    pub(crate) fn prepared(stream: S, runner: MmsRunner, deadline_ms: u64) -> Self {
        Self {
            connection: Some(MmsConnection::new(stream, runner)),
            negotiated: None,
            deadline_ms,
            phase: Phase::Connecting,
        }
    }

    /// Polls once. The construction deadline cannot be extended by later contexts.
    /// Associated is stable and performs no I/O, including after ownership transfer.
    ///
    /// # Errors
    ///
    /// A terminal error drops the connection; subsequent polls return AlreadyFailed.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<ClientConnectStatus, ClientConnectError<S::Error>> {
        match self.phase {
            Phase::Associated => return Ok(ClientConnectStatus::Associated),
            Phase::Failed => return Err(ClientConnectError::AlreadyFailed),
            Phase::Connecting => {}
        }
        let result = self.poll_active(context.with_deadline(self.deadline_ms), now);
        if result.is_err() {
            self.connection = None;
            self.phase = Phase::Failed;
        }
        result
    }

    /// Returns the successfully associated connection and owned negotiation result once.
    /// No connection is exposed while negotiation is incomplete or after failure.
    pub fn take_associated_connection(
        &mut self,
    ) -> Option<(MmsConnection<S>, NegotiatedClientParameters)> {
        if self.phase != Phase::Associated {
            return None;
        }
        self.connection.take().zip(self.negotiated.take())
    }

    fn poll_active(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<ClientConnectStatus, ClientConnectError<S::Error>> {
        context.checkpoint().map_err(ClientConnectError::Stopped)?;
        if now >= self.deadline_ms {
            return Err(ClientConnectError::Stopped(OperationStop::DeadlineElapsed));
        }
        let status = self
            .connection
            .as_mut()
            .expect("connecting owns transport")
            .pump(context, now)
            .map_err(|error| {
                if let Some(stop) = error.operation_stop() {
                    ClientConnectError::Stopped(stop)
                } else {
                    ClientConnectError::Connection(error)
                }
            })?;
        match status {
            MmsPumpStatus::Event(MmsEvent::Associated(parameters)) => {
                self.negotiated = Some(parameters);
                self.phase = Phase::Associated;
                Ok(ClientConnectStatus::Associated)
            }
            MmsPumpStatus::Event(MmsEvent::AssociationRejected) => {
                Err(ClientConnectError::Rejected)
            }
            MmsPumpStatus::Progress => Ok(ClientConnectStatus::Progress),
            MmsPumpStatus::WouldBlock => Ok(ClientConnectStatus::WouldBlock),
            other => Err(ClientConnectError::Unexpected(Box::new(other))),
        }
    }
}
/// Standard TCP client establishment driver.
#[cfg(feature = "std")]
pub type StdMmsClientConnect = MmsClientConnect<StdTcpStream>;
#[cfg(feature = "std")]
impl MmsClientConnect<StdTcpStream> {
    /// Validates/queues the COTP proposal before opening TCP under the supplied context.
    /// Snapshots its absolute deadline for subsequent non-blocking association polls.
    /// A stricter Initiate deadline in the runner still applies.
    ///
    /// # Errors
    ///
    /// Returns cancellation/deadline, configuration or TCP failures without retaining a socket.
    pub fn connect(
        remote: SocketAddr,
        context: OperationContext<'_>,
        mut runner: MmsRunner,
        options: ClientConnectOptions<'_>,
    ) -> Result<Self, ClientConnectError<TcpError>> {
        context.checkpoint().map_err(ClientConnectError::Stopped)?;
        runner
            .begin(
                options.calling_tsap,
                options.called_tsap,
                options.tpdu_size_exponent,
            )
            .map_err(ClientConnectError::Configure)?;
        let stream =
            StdTcpStream::connect(remote, context).map_err(ClientConnectError::Transport)?;
        Ok(Self::prepared(stream, runner, context.deadline_ms()))
    }
}
