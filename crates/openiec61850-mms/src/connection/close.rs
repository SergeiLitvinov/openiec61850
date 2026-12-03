//! Owned, non-blocking client ACSE release and transport shutdown.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
use super::{MmsConnection, MmsConnectionError, MmsPumpStatus, MmsShutdownStatus};
use crate::error_pdu::OwnedServiceError;
use crate::runner::{MmsEvent, MmsRunnerError};
use crate::variable_access::information_report::{InformationReportLimits, OwnedInformationReport};
use alloc::boxed::Box;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};

/// Outcome of one bounded client close poll.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientCloseStatus {
    /// Bytes or the close state advanced; poll again.
    Progress,
    /// Neither direction can progress yet.
    WouldBlock,
    /// Release, local write shutdown and peer EOF completed; connection was dropped.
    Closed,
    /// Peer returned NotFinished; recover the still-owned connection to resume services.
    Refused,
    /// Peer declined MMS Conclude; recover the connection and owned error.
    ConcludeRefused,
    /// One explicitly enabled report received before the Conclude response.
    /// Closing continues with its original deadline; no request may be queued.
    InformationReport(OwnedInformationReport),
}

/// Terminal close failure. Any retained stream is dropped before this is returned.
pub enum ClientCloseError<E> {
    /// Caller cancellation or an absolute deadline.
    Stopped(OperationStop),
    /// Protocol, transport or shutdown failure.
    Connection(MmsConnectionError<E>),
    /// Peer EOF or an unrelated event arrived before the expected close transition.
    Unexpected(Box<MmsPumpStatus>),
    /// The driver previously failed; no further I/O is performed.
    AlreadyFailed,
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for ClientCloseError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stopped(value_0) => f.debug_tuple("Stopped").field(value_0).finish(),
            Self::Connection(value_0) => f.debug_tuple("Connection").field(value_0).finish(),
            Self::Unexpected(_) => f.debug_tuple("Unexpected").field(&"[REDACTED]").finish(),
            Self::AlreadyFailed => f.write_str("AlreadyFailed"),
        }
    }
}

impl<E: Display> Display for ClientCloseError<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped(stop) => write!(f, "MMS client close stopped: {stop}"),
            Self::Connection(error) => write!(f, "MMS client close failed: {error}"),
            Self::Unexpected(_) => f.write_str("unexpected MMS client close status"),
            Self::AlreadyFailed => f.write_str("MMS client close already failed"),
        }
    }
}
impl<E: Error + 'static> Error for ClientCloseError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Stopped(stop) => Some(stop),
            Self::Connection(error) => Some(error),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    ConcludeStart,
    Conclude,
    Start,
    Release,
    Shutdown,
    Eof,
    Refused,
    /// Peer declined MMS Conclude; recover the connection and owned error.
    ConcludeRefused,
    Closed,
    Failed,
}

/// Owns a client connection through release, draining, write shutdown and peer EOF.
///
/// Complete outstanding application operations before handing over the connection.
/// Each poll performs at most one connection pump and one shutdown attempt. This
/// default constructor sends ACSE release directly; `with_conclude` first completes
/// MMS Conclude. Neither mode retries services.
/// Deadlines/cancellation, malformed input, unexpected data and transport failures
/// drop the connection. Refusal retains it for explicit recovery; no automatic retry.
/// Dropping the driver also drops any retained connection and its admission permit.
pub struct MmsClientClose<S> {
    connection: Option<MmsConnection<S>>,
    deadline_ms: u64,
    phase: Phase,
    peer_eof: bool,
    require_conclude: bool,
    conclude_refusal: Option<OwnedServiceError>,
    report_limits: Option<InformationReportLimits>,
}
impl<S: ByteStream> MmsClientClose<S> {
    pub(crate) fn stream(&self) -> Option<&S> {
        self.connection.as_ref().map(MmsConnection::stream)
    }

    /// Takes ownership without I/O. The first poll initiates client ACSE release.
    /// The deadline is absolute in the same clock domain as poll's now value.
    #[must_use]
    pub const fn new(connection: MmsConnection<S>, deadline_ms: u64) -> Self {
        Self {
            connection: Some(connection),
            deadline_ms,
            phase: Phase::Start,
            peer_eof: false,
            require_conclude: false,
            conclude_refusal: None,
            report_limits: None,
        }
    }

    /// Takes ownership for MMS Conclude, then ACSE release, shutdown and peer EOF.
    /// One absolute deadline covers every phase. No services may be outstanding.
    /// A valid negative Conclude permits explicit recovery. Malformed data, collision,
    /// disabled report or later release refusal is terminal. Opt into reports with
    /// `with_conclude_and_reports`; no reports are accepted after positive Conclude.
    #[must_use]
    pub const fn with_conclude(connection: MmsConnection<S>, deadline_ms: u64) -> Self {
        Self {
            connection: Some(connection),
            deadline_ms,
            phase: Phase::ConcludeStart,
            peer_eof: false,
            require_conclude: true,
            conclude_refusal: None,
            report_limits: None,
        }
    }

    /// Takes ownership for Conclude with bounded report delivery before its response.
    /// Emits at most one owned report per poll, without a queue or deadline extension.
    /// New MMS requests remain blocked. Positive Conclude ends report reception.
    #[must_use]
    pub const fn with_conclude_and_reports(
        connection: MmsConnection<S>,
        deadline_ms: u64,
        limits: InformationReportLimits,
    ) -> Self {
        let mut close = Self::with_conclude(connection, deadline_ms);
        close.report_limits = Some(limits);
        close
    }

    /// Polls bounded close progress using the caller's monotonic clock and I/O context.
    ///
    /// The stored deadline cannot be extended by subsequent polls. The I/O context
    /// may stop earlier. Closed/Refused are stable terminal outcomes with no I/O.
    ///
    /// # Errors
    ///
    /// Any failure drops the stream and makes subsequent polls return AlreadyFailed.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<ClientCloseStatus, ClientCloseError<S::Error>> {
        match self.phase {
            Phase::Closed => return Ok(ClientCloseStatus::Closed),
            Phase::Refused => return Ok(ClientCloseStatus::Refused),
            Phase::ConcludeRefused => return Ok(ClientCloseStatus::ConcludeRefused),
            Phase::Failed => return Err(ClientCloseError::AlreadyFailed),
            _ => {}
        }
        let result = self.poll_active(context, now);
        if result.is_err() {
            self.connection = None;
            self.phase = Phase::Failed;
        }
        result
    }

    /// Recovers a refused connection once; returns None in every other state.
    pub fn take_refused_connection(&mut self) -> Option<MmsConnection<S>> {
        if self.phase == Phase::Refused {
            self.connection.take()
        } else {
            None
        }
    }

    /// Recovers a refused Conclude connection and its error exactly once.
    /// The MMS association and its original negotiated request limits remain active.
    pub fn take_conclude_refusal(&mut self) -> Option<(MmsConnection<S>, OwnedServiceError)> {
        if self.phase != Phase::ConcludeRefused {
            return None;
        }
        Some((self.connection.take()?, self.conclude_refusal.take()?))
    }

    fn poll_active(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<ClientCloseStatus, ClientCloseError<S::Error>> {
        context.checkpoint().map_err(ClientCloseError::Stopped)?;
        if now >= self.deadline_ms {
            return Err(ClientCloseError::Stopped(OperationStop::DeadlineElapsed));
        }
        let connection = self
            .connection
            .as_mut()
            .expect("active close owns a connection");
        if self.phase == Phase::ConcludeStart {
            connection
                .runner_mut()
                .queue_conclude::<S::Error>()
                .map_err(MmsConnectionError::Runner)
                .map_err(ClientCloseError::Connection)?;
            self.phase = Phase::Conclude;
            return Ok(ClientCloseStatus::Progress);
        }
        if self.phase == Phase::Start {
            connection
                .runner_mut()
                .begin_release::<S::Error>(None)
                .map_err(MmsConnectionError::Runner)
                .map_err(ClientCloseError::Connection)?;
            self.phase = Phase::Release;
            return Ok(ClientCloseStatus::Progress);
        }
        if self.phase == Phase::Shutdown
            && connection
                .shutdown_write()
                .map_err(ClientCloseError::Connection)?
                == MmsShutdownStatus::Shutdown
        {
            self.phase = Phase::Eof;
            if self.peer_eof {
                self.connection = None;
                self.phase = Phase::Closed;
                return Ok(ClientCloseStatus::Closed);
            }
            return Ok(ClientCloseStatus::Progress);
        }
        let status = connection.pump(context, now).map_err(|error| {
            if let Some(stop) = error.operation_stop() {
                ClientCloseError::Stopped(stop)
            } else {
                ClientCloseError::Connection(error)
            }
        })?;
        match status {
            MmsPumpStatus::Event(MmsEvent::Data(data))
                if self.phase == Phase::Conclude
                    && self.report_limits.is_some()
                    && data.first() == Some(&0xa3) =>
            {
                let report = OwnedInformationReport::decode(
                    &data,
                    self.report_limits.expect("enabled report limits"),
                )
                .map_err(MmsRunnerError::VariableAccess)
                .map_err(MmsConnectionError::Runner)
                .map_err(ClientCloseError::Connection)?;
                Ok(ClientCloseStatus::InformationReport(report))
            }
            MmsPumpStatus::Event(MmsEvent::ConcludeRefused(error))
                if self.phase == Phase::Conclude =>
            {
                self.conclude_refusal = Some(error);
                self.phase = Phase::ConcludeRefused;
                Ok(ClientCloseStatus::ConcludeRefused)
            }
            MmsPumpStatus::Event(MmsEvent::Concluded) if self.phase == Phase::Conclude => {
                self.phase = Phase::Start;
                Ok(ClientCloseStatus::Progress)
            }
            MmsPumpStatus::Event(MmsEvent::Released) if self.phase == Phase::Release => {
                self.phase = Phase::Shutdown;
                Ok(ClientCloseStatus::Progress)
            }
            MmsPumpStatus::Event(MmsEvent::ReleaseRefused)
                if self.phase == Phase::Release && !self.require_conclude =>
            {
                self.phase = Phase::Refused;
                Ok(ClientCloseStatus::Refused)
            }
            MmsPumpStatus::EndOfStream
                if self.phase == Phase::Shutdown || self.phase == Phase::Eof =>
            {
                self.peer_eof = true;
                if self.phase == Phase::Eof {
                    self.connection = None;
                    self.phase = Phase::Closed;
                    Ok(ClientCloseStatus::Closed)
                } else {
                    Ok(ClientCloseStatus::Progress)
                }
            }
            MmsPumpStatus::Progress => Ok(ClientCloseStatus::Progress),
            MmsPumpStatus::WouldBlock => Ok(ClientCloseStatus::WouldBlock),
            other => Err(ClientCloseError::Unexpected(Box::new(other))),
        }
    }
}
