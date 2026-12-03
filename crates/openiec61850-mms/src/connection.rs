//! Socket-owning non-blocking connection facade for the composed MMS runner.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

use alloc::boxed::Box;
#[cfg(all(test, feature = "std"))]
use alloc::vec;
#[cfg(all(test, feature = "std"))]
use alloc::vec::Vec;
mod connect;
pub use connect::{
    ClientConnectError, ClientConnectOptions, ClientConnectStatus, MmsClientConnect,
};
mod close;
pub use close::{ClientCloseError, ClientCloseStatus, MmsClientClose};

use crate::runner::{MmsEvent, MmsRunner, MmsRunnerError};
#[cfg(feature = "std")]
pub use connect::StdMmsClientConnect;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use core::net::SocketAddr;
use openiec61850_acse::{AssociateResponse, AssociateResult};
pub use openiec61850_osi::TpktTransmitStatus;
use openiec61850_osi::{TpktReceiveStatus, TpktStreamError};
use openiec61850_platform::{
    AcceptStatus, ByteListener, ByteStream, OperationContext, PeerMetadata,
};
use openiec61850_platform::{AdmissionController, AdmissionError, ConnectionPermit};
#[cfg(feature = "std")]
use openiec61850_platform::{StdTcpListener, StdTcpStream, TcpError};
use openiec61850_presentation::ContextResult;

/// Outcome of one bounded, non-blocking connection pump.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MmsPumpStatus {
    /// One owned upper-layer event is ready.
    Event(MmsEvent),
    /// At least one byte or lower protocol transition progressed.
    Progress,
    /// Neither socket direction can currently progress.
    WouldBlock,
    /// Peer performed an orderly write-side shutdown at a TPKT boundary.
    EndOfStream,
}

/// Result of an orderly write-side shutdown attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmsShutdownStatus {
    /// The transport write side was shut down.
    Shutdown,
    /// Encoded protocol bytes must be pumped before shutdown can proceed.
    Draining {
        /// Number of framed bytes still queued for transmission.
        pending_octets: usize,
    },
}

/// Outcome of one bounded, non-blocking MMS listener accept attempt.
pub enum MmsAcceptStatus<S> {
    /// One connection and its freshly configured responder runner are ready.
    Accepted(Box<MmsConnection<S>>),
    /// No connection is currently ready.
    WouldBlock,
}

/// Listener facade failure.
#[derive(Eq, PartialEq)]
pub enum MmsAcceptError<E, C> {
    /// Transport listener failed.
    Transport(E),
    /// Application could not construct the responder runner for the accepted peer.
    Configure(C),
    /// Runtime-wide connection, handshake, or aggregate buffer quota was exhausted.
    Admission(AdmissionError),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug, C: core::fmt::Debug> core::fmt::Debug for MmsAcceptError<E, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(_) => f.debug_tuple("Transport").field(&"[REDACTED]").finish(),
            Self::Configure(_) => f.debug_tuple("Configure").field(&"[REDACTED]").finish(),
            Self::Admission(value_0) => f.debug_tuple("Admission").field(value_0).finish(),
        }
    }
}

impl<E: Display, C: Display> Display for MmsAcceptError<E, C> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(_) => formatter.write_str("MMS listener transport failure"),
            Self::Configure(_) => formatter.write_str("MMS responder configuration failure"),
            Self::Admission(error) => write!(formatter, "MMS connection admission error: {error}"),
        }
    }
}

impl<E: Error + 'static, C: Error + 'static> Error for MmsAcceptError<E, C> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Configure(error) => Some(error),
            Self::Admission(error) => Some(error),
        }
    }
}

/// Connection facade failure.
#[derive(Eq, PartialEq)]
pub enum MmsConnectionError<E> {
    /// Composed protocol runner failed.
    Runner(MmsRunnerError<E>),
    /// Incremental socket framing failed.
    Framing(TpktStreamError<E>),
    /// Orderly write shutdown failed.
    Shutdown(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for MmsConnectionError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Runner(value_0) => f.debug_tuple("Runner").field(value_0).finish(),
            Self::Framing(value_0) => f.debug_tuple("Framing").field(value_0).finish(),
            Self::Shutdown(_) => f.debug_tuple("Shutdown").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: Display> Display for MmsConnectionError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runner(error) => write!(formatter, "MMS connection runner error: {error}"),
            Self::Framing(error) => write!(formatter, "MMS connection framing error: {error}"),
            Self::Shutdown(_) => formatter.write_str("MMS connection shutdown failure"),
        }
    }
}

impl<E> MmsConnectionError<E> {
    /// Extracts a cooperative I/O stop without classifying it as a peer failure.
    pub fn operation_stop(&self) -> Option<openiec61850_platform::OperationStop> {
        match self {
            Self::Framing(TpktStreamError::Stopped(stop)) => Some(*stop),
            _ => None,
        }
    }
}

impl<E> From<openiec61850_platform::OperationStop> for MmsConnectionError<E> {
    fn from(stop: openiec61850_platform::OperationStop) -> Self {
        Self::Framing(TpktStreamError::Stopped(stop))
    }
}

impl<E: Error + 'static> Error for MmsConnectionError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Runner(error) => Some(error),
            Self::Framing(error) => Some(error),
            Self::Shutdown(error) => Some(error),
        }
    }
}

/// Owns one non-blocking byte stream and its complete MMS protocol runner.
pub struct MmsConnection<S> {
    stream: S,
    runner: MmsRunner,
    admission: Option<ConnectionPermit>,
}

/// Owns a non-blocking listener and creates one isolated MMS runner per accepted stream.
pub struct MmsListener<L> {
    listener: L,
}

impl<L: ByteListener> MmsListener<L> {
    /// Wraps an established non-blocking listener.
    #[must_use]
    pub const fn new(listener: L) -> Self {
        Self { listener }
    }

    /// Returns the bound local address, when the listener exposes it.
    #[must_use]
    pub fn local_address(&self) -> Option<SocketAddr> {
        self.listener.local_address()
    }

    /// Accepts at most one stream and configures its responder runner.
    ///
    /// The factory is called only after a stream is accepted and receives its peer metadata.
    ///
    /// # Errors
    ///
    /// Returns transport accept or application runner-configuration failures.
    pub fn accept_with<F, C>(
        &self,
        configure: F,
    ) -> Result<MmsAcceptStatus<L::Stream>, MmsAcceptError<L::Error, C>>
    where
        F: FnOnce(PeerMetadata) -> Result<MmsRunner, C>,
    {
        match self.listener.accept().map_err(MmsAcceptError::Transport)? {
            AcceptStatus::Accepted(stream) => {
                let runner =
                    configure(stream.peer_metadata()).map_err(MmsAcceptError::Configure)?;
                Ok(MmsAcceptStatus::Accepted(Box::new(MmsConnection::new(
                    stream, runner,
                ))))
            }
            AcceptStatus::WouldBlock => Ok(MmsAcceptStatus::WouldBlock),
        }
    }

    /// Accepts at most one stream after reserving runtime-wide connection and buffer quotas.
    ///
    /// The returned connection owns the permit. Dropping it releases every retained quota.
    /// Applications must call [`MmsConnection::mark_established`] after successfully accepting the
    /// MMS association so the incomplete-handshake quota is released.
    ///
    /// # Errors
    ///
    /// Returns transport, admission, or application runner-configuration failures.
    pub fn accept_with_admission<F, C>(
        &self,
        admission: &AdmissionController,
        buffered_octets: usize,
        configure: F,
    ) -> Result<MmsAcceptStatus<L::Stream>, MmsAcceptError<L::Error, C>>
    where
        F: FnOnce(PeerMetadata) -> Result<MmsRunner, C>,
    {
        match self.listener.accept().map_err(MmsAcceptError::Transport)? {
            AcceptStatus::Accepted(stream) => {
                let permit = admission
                    .try_admit_handshake(buffered_octets)
                    .map_err(MmsAcceptError::Admission)?;
                let runner =
                    configure(stream.peer_metadata()).map_err(MmsAcceptError::Configure)?;
                Ok(MmsAcceptStatus::Accepted(Box::new(
                    MmsConnection::new(stream, runner).with_admission(permit),
                )))
            }
            AcceptStatus::WouldBlock => Ok(MmsAcceptStatus::WouldBlock),
        }
    }

    /// Returns the owned listener.
    #[must_use]
    pub fn into_inner(self) -> L {
        self.listener
    }
}

impl<S: ByteStream> MmsConnection<S> {
    /// Combines an established byte stream and a freshly configured runner.
    #[must_use]
    pub const fn new(stream: S, runner: MmsRunner) -> Self {
        Self {
            stream,
            runner,
            admission: None,
        }
    }

    fn with_admission(mut self, permit: ConnectionPermit) -> Self {
        self.admission = Some(permit);
        self
    }

    /// Releases the incomplete-handshake quota while retaining connection and buffer quotas.
    ///
    /// Repeated calls and calls on connections accepted without admission control are harmless.
    pub fn mark_established(&mut self) {
        if let Some(permit) = &mut self.admission {
            permit.mark_established();
        }
    }

    /// Queues one server AARE response and atomically completes admission on acceptance.
    ///
    /// Rejections and failed queueing retain the incomplete-handshake quota until the connection
    /// is dropped. This prevents a failed or rejected association from being counted as active.
    ///
    /// # Errors
    ///
    /// Returns response-shape, role/state, encoding, or lower queueing failures.
    pub fn respond_association(
        &mut self,
        session_responding_selector: Option<&[u8]>,
        presentation_responding_selector: Option<&[u8]>,
        context_results: &[ContextResult],
        response: AssociateResponse<'_>,
    ) -> Result<(), MmsConnectionError<S::Error>> {
        let accepted = response.result == AssociateResult::Accepted;
        self.runner
            .respond::<S::Error>(
                session_responding_selector,
                presentation_responding_selector,
                context_results,
                response,
            )
            .map_err(MmsConnectionError::Runner)?;
        if accepted {
            self.mark_established();
        }
        Ok(())
    }

    /// Returns transport endpoint metadata.
    #[must_use]
    pub fn peer_metadata(&self) -> PeerMetadata {
        self.stream.peer_metadata()
    }

    /// Exposes the runner for association and typed service operations.
    pub fn runner_mut(&mut self) -> &mut MmsRunner {
        &mut self.runner
    }

    /// Performs bounded protocol work and at most one receive and transmit socket operation.
    ///
    /// `now` must use the MMS request-deadline clock domain. The I/O `context` independently
    /// enforces cancellation and a deadline at every socket boundary.
    ///
    /// # Errors
    ///
    /// Returns protocol, cancellation/deadline, framing, or transport failures.
    pub fn pump(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MmsPumpStatus, MmsConnectionError<S::Error>> {
        self.pump_observed(context, now, &mut false)
    }
    pub(crate) fn pump_observed(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
        transmitted: &mut bool,
    ) -> Result<MmsPumpStatus, MmsConnectionError<S::Error>> {
        *transmitted = false;
        context.checkpoint().map_err(MmsConnectionError::from)?;
        if let Some(event) = self
            .runner
            .process_next(now)
            .map_err(MmsConnectionError::Runner)?
        {
            return Ok(MmsPumpStatus::Event(event));
        }

        let framing = self
            .runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut();
        let mut observer = openiec61850_platform::TransmitObservation::new(&mut self.stream);
        let transmit = framing.pump_transmit(&mut observer, context);
        *transmitted = observer.transmit_started();
        let transmit = transmit.map_err(MmsConnectionError::Framing)?;
        let receive = framing
            .pump_receive(&mut self.stream, context)
            .map_err(MmsConnectionError::Framing)?;

        context.checkpoint().map_err(MmsConnectionError::from)?;
        if let Some(event) = self
            .runner
            .process_next(now)
            .map_err(MmsConnectionError::Runner)?
        {
            return Ok(MmsPumpStatus::Event(event));
        }
        if receive == TpktReceiveStatus::EndOfStream {
            return Ok(MmsPumpStatus::EndOfStream);
        }
        if transmit == TpktTransmitStatus::Progress || receive == TpktReceiveStatus::Progress {
            Ok(MmsPumpStatus::Progress)
        } else {
            Ok(MmsPumpStatus::WouldBlock)
        }
    }

    /// Performs an orderly write-side socket shutdown only after queued protocol bytes are sent.
    ///
    /// The receive side remains available so callers can continue pumping until peer EOF.
    ///
    /// # Errors
    ///
    /// Returns the transport backend's shutdown failure.
    pub fn shutdown_write(&mut self) -> Result<MmsShutdownStatus, MmsConnectionError<S::Error>> {
        let pending_octets = self
            .runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pending_transmit_len();
        if pending_octets != 0 {
            return Ok(MmsShutdownStatus::Draining { pending_octets });
        }
        match self
            .stream
            .poll_shutdown_write()
            .map_err(MmsConnectionError::Shutdown)?
        {
            openiec61850_platform::ShutdownStatus::Complete => Ok(MmsShutdownStatus::Shutdown),
            openiec61850_platform::ShutdownStatus::Pending { pending_octets } => {
                Ok(MmsShutdownStatus::Draining { pending_octets })
            }
        }
    }

    /// Transmits queued bytes without reading or processing peer events.
    /// Allows retained server output to free queue capacity without consuming upper input.
    /// Performs at most one transmit operation; no receive, dispatch, replay or shutdown.
    /// # Errors
    /// Original deadline/cancellation, framing or transport failure.
    pub fn flush_transmit(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, MmsConnectionError<S::Error>> {
        self.runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_transmit(&mut self.stream, context)
            .map_err(MmsConnectionError::Framing)
    }

    /// Discards one bounded transport read after Abort without protocol dispatch.
    pub(crate) fn discard_input(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<openiec61850_platform::ReceiveStatus, MmsConnectionError<S::Error>> {
        context
            .checkpoint()
            .map_err(TpktStreamError::Stopped)
            .map_err(MmsConnectionError::Framing)?;
        let mut scratch = [0; 4096];
        let received = self
            .stream
            .receive(&mut scratch)
            .map_err(TpktStreamError::Transport)
            .map_err(MmsConnectionError::Framing)?;
        if matches!(received, openiec61850_platform::ReceiveStatus::Data(0))
            || matches!(received, openiec61850_platform::ReceiveStatus::Data(length) if length > scratch.len())
        {
            return Err(MmsConnectionError::Framing(
                TpktStreamError::TransportContractViolation,
            ));
        }
        context
            .checkpoint()
            .map_err(TpktStreamError::Stopped)
            .map_err(MmsConnectionError::Framing)?;
        Ok(received)
    }

    /// Inspect transport metadata without bypassing the owned protocol queues.
    #[must_use]
    pub const fn stream(&self) -> &S {
        &self.stream
    }

    /// Returns the owned stream and runner for explicit teardown or migration.
    #[must_use]
    pub fn into_parts(self) -> (S, MmsRunner) {
        (self.stream, self.runner)
    }
}

/// Standard-library TCP MMS connection.
#[cfg(feature = "std")]
pub type StdMmsConnection = MmsConnection<StdTcpStream>;

/// Standard-library TCP MMS listener.
#[cfg(feature = "std")]
pub type StdMmsListener = MmsListener<StdTcpListener>;

#[cfg(feature = "std")]
impl MmsListener<StdTcpListener> {
    /// Binds a standard non-blocking TCP listener.
    ///
    /// # Errors
    ///
    /// Returns operating-system bind, address, or non-blocking setup failures.
    pub fn bind(local: SocketAddr) -> Result<Self, TcpError> {
        Ok(Self::new(StdTcpListener::bind(local)?))
    }
}

#[cfg(feature = "std")]
impl MmsConnection<StdTcpStream> {
    /// Connects TCP within the injected deadline and takes ownership of `runner`.
    ///
    /// The caller must configure a fresh initiator runner and invoke `begin` before pumping.
    ///
    /// # Errors
    ///
    /// Returns cancellation, deadline, TCP connect, address, or non-blocking setup failures.
    pub fn connect(
        remote: SocketAddr,
        context: OperationContext<'_>,
        runner: MmsRunner,
    ) -> Result<Self, TcpError> {
        Ok(Self::new(StdTcpStream::connect(remote, context)?, runner))
    }
}

#[cfg(test)]
mod portable_tests;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::confirmed::decode_confirmed_request;
    use crate::data::Data;
    mod client;
    mod close;

    use crate::runner::{OwnedData, ReadResult};
    use crate::server::{ServerPolicy, ServerServiceResponse};
    use crate::services::{
        NameListLimits, ObjectClass, ObjectScope, decode_get_name_list_request,
        encode_get_name_list_response,
    };
    use crate::variable_access::{
        AccessResult, ObjectName, ReadRequest, ReadResponse, VariableAccess, VariableAccessLimits,
        WriteRequest, WriteResult, decode_read_request, decode_write_request, encode_read_response,
        encode_write_response,
    };
    use crate::{BitString, DecodeLimits as MmsLimits, InitiateRequest};
    use core::convert::Infallible;
    use openiec61850_acse::{
        AssociateDiagnostic, AssociateRequest, AssociateResponse, AssociateResult,
        DecodeLimits as AcseLimits,
    };
    use openiec61850_ber::ObjectIdentifier;
    use openiec61850_osi::{SessionConnectionOptions, SessionRunnerConfig, TpktStreamLimits};
    use openiec61850_platform::{
        AdmissionLimits, AdmissionSnapshot, CancellationToken, MonotonicClock, NeverCancel,
        ReceiveStatus, TransmitStatus,
    };
    use openiec61850_presentation::{
        ContextDefinition, ContextResult, ContextResultKind, DecodeLimits as PresentationLimits,
    };
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr};
    use std::thread;

    struct Clock;

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ClientStep {
        Identify,
        DiscoverDevices,
        DiscoverNodes,
        ReadInitial,
        Write,
        ReadUpdated,
        Release,
    }

    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            1
        }
    }

    struct WouldBlockStream;

    impl ByteStream for WouldBlockStream {
        type Error = Infallible;

        fn peer_metadata(&self) -> PeerMetadata {
            PeerMetadata {
                local_address: None,
                remote_address: None,
            }
        }

        fn receive(&mut self, _output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
            Ok(ReceiveStatus::WouldBlock)
        }

        fn transmit(&mut self, _input: &[u8]) -> Result<TransmitStatus, Self::Error> {
            Ok(TransmitStatus::WouldBlock)
        }

        fn shutdown_write(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    struct OneStreamListener(Cell<bool>);

    impl ByteListener for OneStreamListener {
        type Stream = WouldBlockStream;
        type Error = Infallible;

        fn local_address(&self) -> Option<SocketAddr> {
            Some("127.0.0.1:102".parse().expect("address"))
        }

        fn accept(&self) -> Result<AcceptStatus<Self::Stream>, Self::Error> {
            if self.0.replace(false) {
                Ok(AcceptStatus::Accepted(WouldBlockStream))
            } else {
                Ok(AcceptStatus::WouldBlock)
            }
        }
    }

    fn responder() -> MmsRunner {
        responder_with_receive_limit(None)
    }

    fn responder_with_receive_limit(local_detail_called: Option<u32>) -> MmsRunner {
        let bits = BitString {
            unused_bits: 0,
            bytes: &[0x80],
        };
        MmsRunner::responder::<Infallible>(
            1,
            TpktStreamLimits {
                maximum_packet_len: 1_024,
                maximum_pending_transmit: 4_096,
            },
            4_096,
            SessionRunnerConfig::default(),
            PresentationLimits::default(),
            1,
            3,
            AcseLimits::default(),
            crate::DecodeLimits::default(),
            ServerPolicy {
                max_confirmed_pdu_size: 1_024,
                local_detail_called,
                max_outstanding_calling: 1,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: bits,
                services_supported: bits,
            },
        )
        .expect("responder")
    }

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("OID")
    }

    fn initiator() -> MmsRunner {
        let transfer = oid(&[2, 1, 1]);
        let contexts = [
            ContextDefinition {
                identifier: 1,
                abstract_syntax: oid(&[2, 2, 1, 0, 1]),
                transfer_syntaxes: vec![transfer.clone()],
            },
            ContextDefinition {
                identifier: 3,
                abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
                transfer_syntaxes: vec![transfer],
            },
        ];
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        };
        MmsRunner::initiator::<TcpError>(
            0x1111,
            TpktStreamLimits {
                maximum_packet_len: 1_024,
                maximum_pending_transmit: 8_192,
            },
            4_096,
            SessionRunnerConfig::default(),
            SessionConnectionOptions {
                version: 2,
                session_requirements: Some(2),
                ..SessionConnectionOptions::default()
            },
            PresentationLimits::default(),
            None,
            None,
            &contexts,
            1,
            3,
            AcseLimits::default(),
            MmsLimits::default(),
            AssociateRequest {
                application_context: &application_context,
                called: None,
                calling: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 2,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            90,
        )
        .expect("initiator")
    }

    #[test]
    fn pump_is_non_blocking_and_observes_cancellation() {
        static CLOCK: Clock = Clock;
        let cancellation = CancellationToken::default();
        let context = OperationContext::new(100, &CLOCK, &cancellation);
        let mut connection = MmsConnection::new(WouldBlockStream, responder());
        assert_eq!(connection.pump(context, 1), Ok(MmsPumpStatus::WouldBlock));
        cancellation.cancel();
        assert!(matches!(
            connection.pump(context, 1),
            Err(MmsConnectionError::Framing(TpktStreamError::Stopped(
                openiec61850_platform::OperationStop::Cancelled
            )))
        ));
    }

    #[test]
    fn shutdown_waits_for_queued_protocol_bytes() {
        static CLOCK: Clock = Clock;
        static CANCELLATION: NeverCancel = NeverCancel;
        let context = OperationContext::new(100, &CLOCK, &CANCELLATION);
        let mut runner = initiator();
        runner
            .begin::<Infallible>(None, None, Some(8))
            .expect("queue COTP connect");
        let mut connection = MmsConnection::new(WouldBlockStream, runner);
        assert!(matches!(
            connection.shutdown_write(),
            Ok(MmsShutdownStatus::Draining { pending_octets }) if pending_octets != 0
        ));
        assert_eq!(connection.pump(context, 1), Ok(MmsPumpStatus::WouldBlock));
    }

    #[test]
    fn listener_configures_exactly_one_runner_per_accepted_stream() {
        let listener = MmsListener::new(OneStreamListener(Cell::new(true)));
        assert_eq!(
            listener.local_address(),
            Some("127.0.0.1:102".parse().expect("address"))
        );
        let configured = Cell::new(0);
        let accepted = listener
            .accept_with(|_| {
                configured.set(configured.get() + 1);
                Ok::<_, Infallible>(responder())
            })
            .expect("accept");
        assert!(matches!(accepted, MmsAcceptStatus::Accepted(_)));
        assert_eq!(configured.get(), 1);
        let waiting = listener
            .accept_with(|_| {
                configured.set(configured.get() + 1);
                Ok::<_, Infallible>(responder())
            })
            .expect("poll accept");
        assert!(matches!(waiting, MmsAcceptStatus::WouldBlock));
        assert_eq!(configured.get(), 1);
    }

    #[test]
    fn admitted_connection_releases_handshake_and_lifetime_quotas() {
        let admission = AdmissionController::new(AdmissionLimits {
            max_connections: 1,
            max_handshakes: 1,
            max_buffered_octets: 8,
        })
        .expect("admission limits");
        let listener = MmsListener::new(OneStreamListener(Cell::new(true)));
        let MmsAcceptStatus::Accepted(mut connection) = listener
            .accept_with_admission(&admission, 8, |_| Ok::<_, Infallible>(responder()))
            .expect("admitted connection")
        else {
            panic!("expected connection")
        };
        assert_eq!(
            admission.snapshot(),
            AdmissionSnapshot {
                connections: 1,
                handshakes: 1,
                buffered_octets: 8,
            }
        );
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        assert!(matches!(
            connection.respond_association(
                None,
                None,
                &[],
                AssociateResponse {
                    application_context: &application_context,
                    result: AssociateResult::Accepted,
                    diagnostic: AssociateDiagnostic::User(0),
                    responding: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &[],
                },
            ),
            Err(MmsConnectionError::Runner(MmsRunnerError::UnexpectedState))
        ));
        assert_eq!(admission.snapshot().handshakes, 1);
        connection.mark_established();
        assert_eq!(admission.snapshot().handshakes, 0);
        drop(connection);
        assert_eq!(
            admission.snapshot(),
            AdmissionSnapshot {
                connections: 0,
                handshakes: 0,
                buffered_octets: 0,
            }
        );
    }

    #[test]
    fn live_listener_rejects_exhausted_quota_and_recovers() {
        static CLOCK: Clock = Clock;
        static CANCELLATION: NeverCancel = NeverCancel;
        let context = OperationContext::new(100, &CLOCK, &CANCELLATION);
        let admission = AdmissionController::new(AdmissionLimits {
            max_connections: 1,
            max_handshakes: 1,
            max_buffered_octets: 8,
        })
        .expect("admission limits");
        let held = admission.try_admit_handshake(8).expect("held quota");
        let listener = StdMmsListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("bind loopback");
        let address = listener.local_address().expect("listener address");
        let mut rejected_client = StdTcpStream::connect(address, context).expect("first connect");
        let configured = Cell::new(0);
        loop {
            match listener.accept_with_admission(&admission, 8, |_| {
                configured.set(configured.get() + 1);
                Ok::<_, Infallible>(responder())
            }) {
                Err(MmsAcceptError::Admission(AdmissionError::ConnectionLimit)) => break,
                Ok(MmsAcceptStatus::WouldBlock) => thread::yield_now(),
                Ok(MmsAcceptStatus::Accepted(_)) => panic!("exhausted quota admitted connection"),
                Err(error) => panic!("unexpected admission result: {error}"),
            }
        }
        assert_eq!(configured.get(), 0);
        assert_eq!(
            admission.snapshot(),
            AdmissionSnapshot {
                connections: 1,
                handshakes: 1,
                buffered_octets: 8,
            }
        );
        let mut input = [0_u8; 1];
        for _ in 0..10_000 {
            match rejected_client.receive(&mut input).expect("observe close") {
                ReceiveStatus::EndOfStream => break,
                ReceiveStatus::WouldBlock => thread::yield_now(),
                ReceiveStatus::Data(_) => panic!("rejected connection received application data"),
            }
        }
        assert_eq!(
            rejected_client.receive(&mut input).expect("closed stream"),
            ReceiveStatus::EndOfStream
        );

        drop(held);
        let accepted_client = StdTcpStream::connect(address, context).expect("retry connect");
        let accepted = loop {
            match listener
                .accept_with_admission(&admission, 8, |_| {
                    configured.set(configured.get() + 1);
                    Ok::<_, Infallible>(responder())
                })
                .expect("retry accept")
            {
                MmsAcceptStatus::Accepted(connection) => break connection,
                MmsAcceptStatus::WouldBlock => thread::yield_now(),
            }
        };
        assert_eq!(configured.get(), 1);
        drop(accepted);
        drop(accepted_client);
        assert_eq!(
            admission.snapshot(),
            AdmissionSnapshot {
                connections: 0,
                handshakes: 0,
                buffered_octets: 0,
            }
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered live TCP scenario proves discovery, variable access, and release"
    )]
    fn loopback_discovers_reads_writes_and_releases() {
        static CLOCK: Clock = Clock;
        static CANCELLATION: NeverCancel = NeverCancel;
        let context = OperationContext::new(100, &CLOCK, &CANCELLATION);
        let listener = StdMmsListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("bind loopback");
        let address = listener.local_address().expect("listener address");
        let admission = AdmissionController::new(AdmissionLimits {
            max_connections: 1,
            max_handshakes: 1,
            max_buffered_octets: 16_384,
        })
        .expect("admission limits");
        let mut client_runner = initiator();
        client_runner
            .begin::<TcpError>(None, None, Some(8))
            .expect("begin client");
        let mut client =
            StdMmsConnection::connect(address, context, client_runner).expect("connect loopback");
        let mut server = loop {
            match listener
                .accept_with_admission(&admission, 16_384, |_| Ok::<_, Infallible>(responder()))
                .expect("accept loopback")
            {
                MmsAcceptStatus::Accepted(connection) => break connection,
                MmsAcceptStatus::WouldBlock => thread::yield_now(),
            }
        };
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        let transfer = oid(&[2, 1, 1]);
        let context_results = [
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
        let variable = ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$ST$Mod$stVal",
        };
        let mut client_step = ClientStep::Identify;
        let mut server_value = false;
        let mut discovered = false;
        let mut write_completed = false;
        let mut released = false;
        for _ in 0..10_000 {
            if let MmsPumpStatus::Event(event) = client.pump(context, 1).expect("client pump") {
                match event {
                    MmsEvent::Associated(_) => client
                        .runner_mut()
                        .queue_identify::<TcpError>(1, 90)
                        .expect("queue Identify"),
                    MmsEvent::Data(data) => match client_step {
                        ClientStep::Identify => {
                            let result = client
                                .runner_mut()
                                .accept_identify_response::<TcpError>(&data, 1)
                                .expect("Identify response");
                            assert_eq!(result.vendor_name, b"open-libiec61850");
                            assert_eq!(result.model_name, b"loopback");
                            assert_eq!(result.revision, b"0.0.1");
                            client
                                .runner_mut()
                                .queue_logical_devices::<TcpError>(2, 90, None)
                                .expect("queue discovery");
                            client_step = ClientStep::DiscoverDevices;
                        }
                        ClientStep::DiscoverDevices => {
                            let page = client
                                .runner_mut()
                                .accept_logical_devices::<TcpError>(
                                    &data,
                                    1,
                                    NameListLimits::default(),
                                )
                                .expect("discovery response");
                            assert_eq!(page.identifiers, [b"LD0".to_vec()]);
                            client
                                .runner_mut()
                                .queue_logical_nodes::<TcpError>(3, 90, b"LD0", None)
                                .expect("queue logical nodes");
                            client_step = ClientStep::DiscoverNodes;
                        }
                        ClientStep::DiscoverNodes => {
                            let page = client
                                .runner_mut()
                                .accept_logical_nodes::<TcpError>(
                                    &data,
                                    1,
                                    NameListLimits::default(),
                                )
                                .expect("logical-node response");
                            assert_eq!(page.logical_nodes, [b"LLN0".to_vec(), b"XCBR1".to_vec()]);
                            discovered = true;
                            client
                                .runner_mut()
                                .queue_read::<TcpError>(
                                    4,
                                    90,
                                    &ReadRequest {
                                        specification_with_result: false,
                                        variables: VariableAccess::ListOfVariables(vec![variable]),
                                    },
                                    VariableAccessLimits::default(),
                                )
                                .expect("queue initial Read");
                            client_step = ClientStep::ReadInitial;
                        }
                        ClientStep::ReadInitial | ClientStep::ReadUpdated => {
                            let result = client
                                .runner_mut()
                                .accept_read_response::<TcpError>(
                                    &data,
                                    1,
                                    VariableAccessLimits::default(),
                                )
                                .expect("Read response");
                            let expected = client_step == ClientStep::ReadUpdated;
                            assert_eq!(result, [ReadResult::Success(OwnedData::Boolean(expected))]);
                            if client_step == ClientStep::ReadInitial {
                                client
                                    .runner_mut()
                                    .queue_write::<TcpError>(
                                        5,
                                        90,
                                        &WriteRequest {
                                            variables: VariableAccess::ListOfVariables(vec![
                                                variable,
                                            ]),
                                            values: vec![Data::Boolean(true)],
                                        },
                                        VariableAccessLimits::default(),
                                    )
                                    .expect("queue Write");
                                client_step = ClientStep::Write;
                            } else {
                                client
                                    .runner_mut()
                                    .begin_release::<TcpError>(None)
                                    .expect("begin release");
                                client_step = ClientStep::Release;
                            }
                        }
                        ClientStep::Write => {
                            let result = client
                                .runner_mut()
                                .accept_write_response::<TcpError>(
                                    &data,
                                    1,
                                    VariableAccessLimits::default(),
                                )
                                .expect("Write response");
                            assert_eq!(result, [WriteResult::Success]);
                            write_completed = true;
                            client
                                .runner_mut()
                                .queue_read::<TcpError>(
                                    6,
                                    90,
                                    &ReadRequest {
                                        specification_with_result: false,
                                        variables: VariableAccess::ListOfVariables(vec![variable]),
                                    },
                                    VariableAccessLimits::default(),
                                )
                                .expect("queue updated Read");
                            client_step = ClientStep::ReadUpdated;
                        }
                        ClientStep::Release => panic!("unexpected data during release"),
                    },
                    MmsEvent::Released => {
                        released = true;
                        break;
                    }
                    _ => {}
                }
            }
            if let MmsPumpStatus::Event(event) = server.pump(context, 1).expect("server pump") {
                match event {
                    MmsEvent::AssociationRequested { .. } => {
                        server
                            .respond_association(
                                None,
                                None,
                                &context_results,
                                AssociateResponse {
                                    application_context: &application_context,
                                    result: AssociateResult::Accepted,
                                    diagnostic: AssociateDiagnostic::User(0),
                                    responding: None,
                                    authentication: None,
                                    application_context_names: &[],
                                    implementation_information: None,
                                    user_information: &[],
                                },
                            )
                            .expect("accept association");
                        assert_eq!(admission.snapshot().handshakes, 0);
                    }
                    MmsEvent::Data(data) => {
                        let request = decode_confirmed_request(&data).expect("confirmed request");
                        match request.service.tag_number {
                            2 => {
                                let mut handler =
                                    |_service: crate::confirmed::ConfirmedService<'_>| {
                                        Ok::<_, Infallible>(ServerServiceResponse {
                                            tag_number: 2,
                                            constructed: true,
                                            contents: vec![
                                                0x80, 16, b'o', b'p', b'e', b'n', b'-', b'l', b'i',
                                                b'b', b'i', b'e', b'c', b'6', b'1', b'8', b'5',
                                                b'0', 0x81, 8, b'l', b'o', b'o', b'p', b'b', b'a',
                                                b'c', b'k', 0x82, 5, b'0', b'.', b'0', b'.', b'1',
                                            ],
                                        })
                                    };
                                server
                                    .runner_mut()
                                    .dispatch_confirmed::<TcpError, _>(&data, &mut handler)
                                    .expect("dispatch Identify");
                            }
                            1 => {
                                let (_, name_request) =
                                    decode_get_name_list_request(&data).expect("decode discovery");
                                let mut response = Vec::new();
                                match (name_request.object_class, name_request.object_scope) {
                                    (ObjectClass::Domain, ObjectScope::VmdSpecific) => {
                                        encode_get_name_list_response(
                                            request.invoke_id,
                                            &[b"LD0"],
                                            false,
                                            &mut response,
                                        )
                                        .expect("encode devices");
                                    }
                                    (
                                        ObjectClass::NamedVariable,
                                        ObjectScope::DomainSpecific(b"LD0"),
                                    ) => {
                                        encode_get_name_list_response(
                                            request.invoke_id,
                                            &[b"LLN0$ST$Mod", b"LLN0$MX$Beh", b"XCBR1$ST$Pos"],
                                            false,
                                            &mut response,
                                        )
                                        .expect("encode logical nodes");
                                    }
                                    scope => panic!("unexpected discovery scope {scope:?}"),
                                }
                                server
                                    .runner_mut()
                                    .queue_data::<TcpError>(&response)
                                    .expect("queue discovery");
                            }
                            4 => {
                                let (_, read) = decode_read_request(&data).expect("decode Read");
                                assert_eq!(
                                    read.variables,
                                    VariableAccess::ListOfVariables(vec![variable])
                                );
                                let mut response = Vec::new();
                                encode_read_response(
                                    request.invoke_id,
                                    &ReadResponse {
                                        results: vec![AccessResult::Success(Data::Boolean(
                                            server_value,
                                        ))],
                                    },
                                    &mut response,
                                )
                                .expect("encode Read");
                                server
                                    .runner_mut()
                                    .queue_data::<TcpError>(&response)
                                    .expect("queue Read");
                            }
                            5 => {
                                let (_, write_request) =
                                    decode_write_request(&data).expect("decode Write");
                                assert_eq!(
                                    write_request.variables,
                                    VariableAccess::ListOfVariables(vec![variable])
                                );
                                assert_eq!(write_request.values, [Data::Boolean(true)]);
                                server_value = true;
                                let mut response = Vec::new();
                                encode_write_response(
                                    request.invoke_id,
                                    &[WriteResult::Success],
                                    &mut response,
                                );
                                server
                                    .runner_mut()
                                    .queue_data::<TcpError>(&response)
                                    .expect("queue Write");
                            }
                            tag => panic!("unexpected service tag {tag}"),
                        }
                    }
                    MmsEvent::ReleaseRequested { .. } => server
                        .runner_mut()
                        .respond_release::<TcpError>(None)
                        .expect("respond release"),
                    _ => {}
                }
            }
            thread::yield_now();
        }
        assert!(discovered, "discovery did not complete over loopback");
        assert!(write_completed, "Write did not complete over loopback");
        assert!(server_value, "Write did not update server state");
        assert!(released, "normal release did not complete over loopback");
        assert_eq!(
            client.shutdown_write().expect("client half-close"),
            MmsShutdownStatus::Shutdown
        );
        let mut server_eof = false;
        for _ in 0..10_000 {
            if server.pump(context, 1).expect("server EOF pump") == MmsPumpStatus::EndOfStream {
                server_eof = true;
                break;
            }
            thread::yield_now();
        }
        assert!(server_eof, "server did not observe client EOF");
        assert_eq!(
            server.shutdown_write().expect("server half-close"),
            MmsShutdownStatus::Shutdown
        );
        let mut client_eof = false;
        for _ in 0..10_000 {
            if client.pump(context, 1).expect("client EOF pump") == MmsPumpStatus::EndOfStream {
                client_eof = true;
                break;
            }
            thread::yield_now();
        }
        assert!(client_eof, "client did not observe server EOF");
        drop(server);
        assert_eq!(
            admission.snapshot(),
            AdmissionSnapshot {
                connections: 0,
                handshakes: 0,
                buffered_octets: 0,
            }
        );
    }
}
