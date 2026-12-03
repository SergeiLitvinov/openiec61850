//! Bounded X.225 session runner over the COTP class-0 runner.
//!
//! Standard baseline: ITU-T X.225 (11/1995), Amendments 1-2 (1997), and Technical
//! Corrigendum 1 (03/2000), clauses 5.8, 7.1, 7.4, 7.11, 8.3.13, and 8.4.2.
//! Verification: `OPEN-NORMATIVE`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
mod abort;
mod release;
pub use release::SessionReleaseKind;

use crate::stream::{BorrowedBuffer, TsduParts, storage::Buffer};
use crate::{
    CotpRunnerError, CotpRunnerState, EstablishedConnection, EstablishedSession, InitiatorSession,
    ResponderSession, SegmentedSsdu, SessionConnectionError, SessionConnectionOptions,
    SessionDataError, SessionHandshakeError, SessionHandshakeSliceError, SessionReassemblerState,
    TpktStreamLimits, decode_session_connection, decode_session_data, decode_spdu,
};
use core::error::Error;
use core::fmt::{self, Display, Formatter};

/// Local session endpoint role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    /// Sends CONNECT and validates ACCEPT.
    Initiator,
    /// Validates CONNECT and sends ACCEPT.
    Responder,
}

/// Observable composed transport/session phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionPhase {
    /// COTP has not established yet.
    Transport,
    /// COTP is established and Session CONNECT has not been queued or received.
    Idle,
    /// Responder has validated framing and awaits the upper-layer ACCEPT payload.
    AwaitingResponse,
    /// Initiator awaits Session ACCEPT.
    AwaitingAccept,
    /// User Abort committed; no further session data or release can be sent.
    Aborted,
    /// Session negotiation completed.
    Established,
}

/// Session event delivered to the upper layer.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum SessionEvent {
    /// COTP established; initiators have also queued Session CONNECT.
    TransportEstablished(EstablishedConnection),
    /// Responder received CONNECT and exposes its upper-layer payload before accepting it.
    ConnectReceived {
        /// Presentation connection request carried by CONNECT.
        user_data: Option<Vec<u8>>,
    },
    /// Session CONNECT/ACCEPT completed.
    Established {
        /// Negotiated session properties.
        session: EstablishedSession,
        /// Presentation connection response carried by ACCEPT.
        user_data: Option<Vec<u8>>,
    },
    /// User Abort requesting transport release, with bounded upper-layer bytes.
    Aborted(Vec<u8>),
    /// One complete reassembled SSDU.
    Data(Vec<u8>),
    /// Normal-release carrier and its bounded presentation payload.
    Release {
        /// FINISH, DISCONNECT or NOT-FINISHED.
        kind: SessionReleaseKind,
        /// User-data PI contents.
        data: Vec<u8>,
    },
}

/// Session events borrowing caller or runner working memory until the next mutable call.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedSessionEvent<'a> {
    /// COTP negotiation and Session CONNECT queue admission completed.
    TransportEstablished(EstablishedConnection),
    /// Responder awaits the upper-layer reply; CONNECT payload is borrowed.
    ConnectReceived {
        /// Presentation request, with absent/present-empty preserved.
        user_data: Option<&'a [u8]>,
    },
    /// CONNECT/ACCEPT negotiation completed.
    Established {
        /// Selected properties.
        session: EstablishedSession,
        /// Presentation response.
        user_data: Option<&'a [u8]>,
    },
    /// Terminal User Abort payload.
    Aborted(&'a [u8]),
    /// Complete SSDU from reassembly storage.
    Data(&'a [u8]),
    /// Normal release carrier and its upper-layer payload.
    Release {
        /// Carrier type.
        kind: SessionReleaseKind,
        /// Borrowed payload.
        data: &'a [u8],
    },
}
#[cfg(feature = "alloc")]
impl fmt::Debug for SessionEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let view = match self {
            Self::TransportEstablished(connection) => {
                BorrowedSessionEvent::TransportEstablished(*connection)
            }
            Self::ConnectReceived { user_data } => BorrowedSessionEvent::ConnectReceived {
                user_data: user_data.as_deref(),
            },
            Self::Established { session, user_data } => BorrowedSessionEvent::Established {
                session: *session,
                user_data: user_data.as_deref(),
            },
            Self::Aborted(bytes) => BorrowedSessionEvent::Aborted(bytes),
            Self::Data(bytes) => BorrowedSessionEvent::Data(bytes),
            Self::Release { kind, data } => BorrowedSessionEvent::Release { kind: *kind, data },
        };
        fmt::Debug::fmt(&view, f)
    }
}
impl fmt::Debug for BorrowedSessionEvent<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransportEstablished(connection) => f
                .debug_tuple("TransportEstablished")
                .field(connection)
                .finish(),
            Self::ConnectReceived { user_data } => f
                .debug_struct("ConnectReceived")
                .field("user_data_len", &user_data.map(<[u8]>::len))
                .finish_non_exhaustive(),
            Self::Established { session, user_data } => f
                .debug_struct("Established")
                .field("session", session)
                .field("user_data_len", &user_data.map(<[u8]>::len))
                .finish_non_exhaustive(),
            Self::Aborted(bytes) => f
                .debug_struct("Aborted")
                .field("encoded_len", &bytes.len())
                .finish(),
            Self::Data(bytes) => f
                .debug_struct("Data")
                .field("encoded_len", &bytes.len())
                .finish(),
            Self::Release { kind, data } => f
                .debug_struct("Release")
                .field("kind", kind)
                .field("encoded_len", &data.len())
                .finish_non_exhaustive(),
        }
    }
}
#[cfg(feature = "alloc")]
impl BorrowedSessionEvent<'_> {
    fn into_owned(self) -> SessionEvent {
        match self {
            Self::TransportEstablished(connection) => {
                SessionEvent::TransportEstablished(connection)
            }
            Self::ConnectReceived { user_data } => SessionEvent::ConnectReceived {
                user_data: user_data.map(<[u8]>::to_vec),
            },
            Self::Established { session, user_data } => SessionEvent::Established {
                session,
                user_data: user_data.map(<[u8]>::to_vec),
            },
            Self::Aborted(data) => SessionEvent::Aborted(data.to_vec()),
            Self::Data(data) => SessionEvent::Data(data.to_vec()),
            Self::Release { kind, data } => SessionEvent::Release {
                kind,
                data: data.to_vec(),
            },
        }
    }
}

/// Fixed responder capabilities and session data limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionRunnerConfig {
    /// Use the provisional MMS Give-Tokens + unsegmented DATA TRANSFER wire profile.
    /// COTP performs fragmentation; each SSDU must fit maximum_segment_payload.
    /// Both peers must select the same profile. Default preserves explicit enclosures.
    pub give_tokens_prefix: bool,
    /// Maximum reassembled SSDU length.
    pub maximum_ssdu_len: usize,
    /// Maximum Session user-information bytes per DATA TRANSFER SPDU.
    pub maximum_segment_payload: usize,
    /// Responder protocol-options mask.
    pub supported_protocol_options: u8,
    /// Responder version mask.
    pub supported_versions: u8,
    /// Responder functional-unit mask.
    pub supported_requirements: u16,
}

impl Default for SessionRunnerConfig {
    fn default() -> Self {
        Self {
            give_tokens_prefix: false,
            maximum_ssdu_len: 65_536,
            maximum_segment_payload: 16_384,
            supported_protocol_options: 0,
            supported_versions: 0x02,
            supported_requirements: 0x0002,
        }
    }
}

/// Session, COTP, or configuration failure.
#[derive(Debug, Eq, PartialEq)]
pub enum SessionRunnerError<E> {
    /// Lower COTP runner failed.
    Cotp(CotpRunnerError<E>),
    /// SPDU framing failed.
    Decode(crate::SessionDecodeError),
    /// CONNECT/ACCEPT semantics failed.
    Connection(SessionConnectionError),
    /// CONNECT/ACCEPT negotiation failed.
    Handshake(SessionHandshakeError),
    /// DATA TRANSFER segmentation or reassembly failed.
    Data(SessionDataError),
    /// Operation is invalid in the current phase.
    UnexpectedPhase {
        /// Actual session phase.
        actual: SessionPhase,
    },
    /// Session event did not match the phase or role.
    UnexpectedEvent,
    /// Caller working storage cannot accommodate this complete Session TSDU.
    OutputTooSmall {
        /// Available bytes.
        available: usize,
        /// Exact bytes required.
        required: usize,
    },
    /// Caller connection or scratch storage is smaller than the COTP TSDU bound.
    StorageTooSmall {
        /// Connection/request storage available.
        connection_available: usize,
        /// Encoding scratch available.
        scratch_available: usize,
        /// Required bytes in each buffer.
        required: usize,
    },
    /// SSDU or segment payload bound is zero.
    InvalidDataLimit,
}

impl<E: Display> Display for SessionRunnerError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cotp(error) => write!(formatter, "session transport error: {error}"),
            Self::Decode(error) => write!(formatter, "session framing error: {error}"),
            Self::Connection(error) => write!(formatter, "session connection error: {error}"),
            Self::Handshake(error) => write!(formatter, "session handshake error: {error}"),
            Self::Data(error) => write!(formatter, "session data error: {error}"),
            Self::UnexpectedPhase { actual } => {
                write!(
                    formatter,
                    "session operation is invalid in phase {actual:?}"
                )
            }
            Self::UnexpectedEvent => formatter.write_str("unexpected event for session phase"),
            Self::OutputTooSmall {
                available,
                required,
            } => write!(
                formatter,
                "session output has {available} bytes, requires {required}"
            ),
            Self::StorageTooSmall {
                connection_available,
                scratch_available,
                required,
            } => write!(
                formatter,
                "session connection/scratch storage {connection_available}/{scratch_available} requires {required} bytes each"
            ),
            Self::InvalidDataLimit => formatter.write_str("session data limit must be non-zero"),
        }
    }
}

impl<E: Error + 'static> Error for SessionRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Cotp(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
enum Handshake {
    Initiator(InitiatorSession),
    Responder(ResponderSession),
}

/// Existing owned session runner, sharing the caller-buffer protocol engine.
#[cfg(feature = "alloc")]
pub type SessionRunner = SessionRunnerState<Vec<u8>>;
/// Allocation-free session runner with explicit frame, TSDU, SSDU and working storage.
/// ```
/// use openiec61850_osi::{BorrowedSessionRunner, SessionBuffers, CotpBuffers,
///     SessionRunnerConfig, SessionConnectionOptions, SessionPhase, TpktStreamLimits};
/// let (mut rx, mut tx, mut tsdu, mut ssdu, mut cn, mut scratch) =
///     ([0; 512], [0; 1024], [0; 512], [0; 1024], [0; 512], [0; 512]);
/// let buffers = SessionBuffers { cotp: CotpBuffers { receive_frame: &mut rx,
///     transmit_frame: &mut tx, receive_tsdu: &mut tsdu }, receive_ssdu: &mut ssdu,
///     connection: &mut cn, transmit_session: &mut scratch };
/// let limits = TpktStreamLimits { maximum_packet_len: 512, maximum_pending_transmit: 1024 };
/// let config = SessionRunnerConfig { maximum_ssdu_len: 1024,
///     maximum_segment_payload: 124, ..Default::default() };
/// let mut runner = BorrowedSessionRunner::initiator::<core::convert::Infallible>(
///     1, limits, 512, config, SessionConnectionOptions { version: 2,
///     session_requirements: Some(2), ..Default::default() }, buffers).unwrap();
/// runner.begin::<core::convert::Infallible>(None, None, Some(7)).unwrap();
/// assert_eq!(runner.phase(), SessionPhase::Transport);
/// // Pump cotp_mut().framing_mut() with the device's ByteStream adapter.
/// let buffers = runner.into_buffers();
/// let next = BorrowedSessionRunner::responder::<core::convert::Infallible>(
///     2, limits, 512, config, buffers).unwrap();
/// assert_eq!(next.phase(), SessionPhase::Transport);
/// ```
pub type BorrowedSessionRunner<'a> = SessionRunnerState<BorrowedBuffer<'a>>;

/// Caller-owned working buffers; constructor bounds are checked before byte writes.
pub struct SessionBuffers<'a> {
    /// COTP frame queues and receive TSDU.
    pub cotp: crate::CotpBuffers<'a>,
    /// At least maximum_ssdu_len bytes for complete SSDU reassembly.
    pub receive_ssdu: &'a mut [u8],
    /// At least maximum_tsdu_len bytes for initiating or pending CONNECT.
    pub connection: &'a mut [u8],
    /// At least maximum_tsdu_len bytes for ACCEPT/release/abort encoding.
    pub transmit_session: &'a mut [u8],
}
impl fmt::Debug for SessionBuffers<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBuffers")
            .field("cotp", &self.cotp)
            .field("receive_ssdu_octets", &self.receive_ssdu.len())
            .field("connection_octets", &self.connection.len())
            .field("transmit_session_octets", &self.transmit_session.len())
            .finish()
    }
}
/// Common COTP and Session negotiation, data and lifecycle implementation.
pub struct SessionRunnerState<B> {
    cotp: CotpRunnerState<B>,
    session: SessionCore<B>,
    pending_transport: Option<EstablishedConnection>,
    pending_input: bool,
}
struct SessionCore<B> {
    handshake: Handshake,
    phase: SessionPhase,
    config: SessionRunnerConfig,
    reassembler: SessionReassemblerState<B>,
    release: Option<SessionReleaseKind>,
    connection: B,
    transmit_session: B,
}
fn validate_config<E>(config: SessionRunnerConfig) -> Result<(), SessionRunnerError<E>> {
    if config.maximum_ssdu_len == 0 || config.maximum_segment_payload == 0 {
        Err(SessionRunnerError::InvalidDataLimit)
    } else {
        Ok(())
    }
}
fn handshake_error<E>(error: SessionHandshakeSliceError) -> SessionRunnerError<E> {
    match error {
        SessionHandshakeSliceError::Invalid(error) => SessionRunnerError::Handshake(error),
        SessionHandshakeSliceError::BufferTooSmall { required } => {
            SessionRunnerError::OutputTooSmall {
                available: 0,
                required,
            }
        }
    }
}
// Probe validation and exact length before resizing caller or owned scratch.
fn encode_output<B: Buffer, E>(
    buffer: &mut B,
    mut encode: impl FnMut(&mut [u8]) -> Result<usize, SessionRunnerError<E>>,
) -> Result<usize, SessionRunnerError<E>> {
    let required = match encode(&mut []) {
        Err(SessionRunnerError::OutputTooSmall { required, .. }) | Ok(required) => required,
        Err(error) => return Err(error),
    };
    if required > buffer.limit() {
        return Err(SessionRunnerError::OutputTooSmall {
            available: buffer.limit(),
            required,
        });
    }
    buffer.resize(required, 0);
    encode(buffer)
}

#[cfg(feature = "alloc")]
impl SessionRunnerState<Vec<u8>> {
    /// Creates an initiator, validating and retaining CONNECT before transport I/O.
    /// CONNECT is queued automatically when COTP establishes.
    /// # Errors
    /// COTP/configuration or CONNECT validation/length failures.
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        config: SessionRunnerConfig,
        connect: SessionConnectionOptions<'_>,
    ) -> Result<Self, SessionRunnerError<E>> {
        validate_config(config)?;
        let cotp = crate::CotpRunner::initiator(local_reference, framing_limits, maximum_tsdu_len)
            .map_err(SessionRunnerError::Cotp)?;
        let mut next = InitiatorSession::new();
        let mut connection = Vec::new();
        next.encode_connect(connect, &mut connection)
            .map_err(SessionRunnerError::Handshake)?;
        check_connection_size(connection.len(), maximum_tsdu_len)?;
        Ok(Self::from_parts(
            cotp,
            Handshake::Initiator(next),
            config,
            crate::SessionReassembler::new(config.maximum_ssdu_len),
            connection,
            Vec::new(),
        ))
    }
    /// Creates an idle responder.
    /// # Errors
    /// COTP/configuration failures.
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        config: SessionRunnerConfig,
    ) -> Result<Self, SessionRunnerError<E>> {
        validate_config(config)?;
        let cotp = crate::CotpRunner::responder(local_reference, framing_limits, maximum_tsdu_len)
            .map_err(SessionRunnerError::Cotp)?;
        Ok(Self::from_parts(
            cotp,
            Handshake::Responder(ResponderSession::new()),
            config,
            crate::SessionReassembler::new(config.maximum_ssdu_len),
            Vec::new(),
            Vec::new(),
        ))
    }
    /// Processes one lower TPDU, returning the compatible owned event.
    /// # Errors
    /// Lower transport, Session decoding, state, negotiation or queue capacity.
    pub fn process_next<E>(&mut self) -> Result<Option<SessionEvent>, SessionRunnerError<E>> {
        let mut completed_data = false;
        let event = self.process_next_borrowed()?.and_then(|event| {
            if matches!(event, BorrowedSessionEvent::Data(_)) {
                completed_data = true;
                None
            } else {
                Some(event.into_owned())
            }
        });
        if completed_data {
            Ok(Some(SessionEvent::Data(
                self.session.reassembler.take_completed(),
            )))
        } else {
            Ok(event)
        }
    }
    #[cfg(test)]
    fn process_session_tsdu<E>(
        &mut self,
        data: &[u8],
    ) -> Result<Option<SessionEvent>, SessionRunnerError<E>> {
        self.session
            .process_tsdu(data)
            .map(|event| event.map(BorrowedSessionEvent::into_owned))
    }
}
fn check_connection_size<E>(actual: usize, maximum: usize) -> Result<(), SessionRunnerError<E>> {
    if actual > maximum {
        Err(SessionRunnerError::Cotp(CotpRunnerError::TsduTooLarge {
            maximum,
            actual,
        }))
    } else {
        Ok(())
    }
}
impl<'a> SessionRunnerState<BorrowedBuffer<'a>> {
    /// Creates an allocation-free initiator; inputs are copied into connection storage.
    /// Invalid limits/CONNECT/capacity leave every caller byte unchanged.
    /// # Errors
    /// COTP, configuration, working buffer sizes or CONNECT negotiation/encoding.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit protocol and caller storage configuration"
    )]
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        config: SessionRunnerConfig,
        connect: SessionConnectionOptions<'_>,
        buffers: SessionBuffers<'a>,
    ) -> Result<Self, SessionRunnerError<E>> {
        Self::new_borrowed(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            config,
            Some(connect),
            buffers,
        )
    }
    /// Creates an allocation-free responder with empty logical storage.
    /// # Errors
    /// Invalid configuration, COTP or undersized caller storage; bytes remain unchanged.
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        config: SessionRunnerConfig,
        buffers: SessionBuffers<'a>,
    ) -> Result<Self, SessionRunnerError<E>> {
        Self::new_borrowed(
            local_reference,
            framing_limits,
            maximum_tsdu_len,
            config,
            None,
            buffers,
        )
    }
    fn new_borrowed<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        config: SessionRunnerConfig,
        connect: Option<SessionConnectionOptions<'_>>,
        buffers: SessionBuffers<'a>,
    ) -> Result<Self, SessionRunnerError<E>> {
        validate_config(config)?;
        if buffers.connection.len() < maximum_tsdu_len
            || buffers.transmit_session.len() < maximum_tsdu_len
        {
            return Err(SessionRunnerError::StorageTooSmall {
                connection_available: buffers.connection.len(),
                scratch_available: buffers.transmit_session.len(),
                required: maximum_tsdu_len,
            });
        }
        let reassembler =
            crate::BorrowedSessionReassembler::new(config.maximum_ssdu_len, buffers.receive_ssdu)
                .map_err(SessionRunnerError::Data)?;
        let mut connection = BorrowedBuffer::new(buffers.connection);
        let mut next = InitiatorSession::new();
        // COTP construction is non-destructive; validate it before encoding CONNECT.
        let cotp = if connect.is_some() {
            crate::BorrowedCotpRunner::initiator(
                local_reference,
                framing_limits,
                maximum_tsdu_len,
                buffers.cotp,
            )
        } else {
            crate::BorrowedCotpRunner::responder(
                local_reference,
                framing_limits,
                maximum_tsdu_len,
                buffers.cotp,
            )
        }
        .map_err(SessionRunnerError::Cotp)?;
        let handshake = if let Some(connect) = connect {
            let required = match next.encode_connect_into(connect, &mut []) {
                Err(SessionHandshakeSliceError::BufferTooSmall { required }) | Ok(required) => {
                    required
                }
                Err(error) => return Err(handshake_error(error)),
            };
            check_connection_size(required, maximum_tsdu_len)?;
            encode_output(&mut connection, |output| {
                next.encode_connect_into(connect, output)
                    .map_err(handshake_error)
            })?;
            Handshake::Initiator(next)
        } else {
            Handshake::Responder(ResponderSession::new())
        };
        Ok(Self::from_parts(
            cotp,
            handshake,
            config,
            reassembler,
            connection,
            BorrowedBuffer::new(buffers.transmit_session),
        ))
    }
    /// Borrowed payloads remain valid until another mutable runner call.
    /// # Errors
    /// Lower transport, Session decoding, state, negotiation or queue capacity.
    pub fn process_next<E>(
        &mut self,
    ) -> Result<Option<BorrowedSessionEvent<'_>>, SessionRunnerError<E>> {
        self.process_next_borrowed()
    }
    /// Release all original caller buffers without zeroizing their bytes.
    pub fn into_buffers(self) -> SessionBuffers<'a> {
        SessionBuffers {
            cotp: self.cotp.into_buffers(),
            receive_ssdu: self.session.reassembler.into_buffer(),
            connection: self.session.connection.into_inner(),
            transmit_session: self.session.transmit_session.into_inner(),
        }
    }
}
#[allow(
    private_bounds,
    reason = "storage implementations are sealed behind public owned/borrowed aliases"
)]
impl<B: Buffer> SessionRunnerState<B> {
    fn from_parts(
        cotp: CotpRunnerState<B>,
        handshake: Handshake,
        config: SessionRunnerConfig,
        reassembler: SessionReassemblerState<B>,
        connection: B,
        transmit_session: B,
    ) -> Self {
        Self {
            cotp,
            session: SessionCore {
                handshake,
                phase: SessionPhase::Transport,
                config,
                reassembler,
                release: None,
                connection,
                transmit_session,
            },
            pending_transport: None,
            pending_input: false,
        }
    }
    /// Returns endpoint role.
    pub const fn role(&self) -> SessionRole {
        self.session.role()
    }
    /// Returns observable composed phase.
    pub const fn phase(&self) -> SessionPhase {
        self.session.phase
    }
    /// Lower COTP I/O pumping and explicit transport profile configuration.
    pub fn cotp_mut(&mut self) -> &mut CotpRunnerState<B> {
        &mut self.cotp
    }
    /// Local established lower queues and both TSDU/SSDU assemblies are drained.
    /// Retained invalid input and transport decisions block; completed delivered views do not.
    /// This does not inspect driver/kernel/peer queues or acknowledge remote processing.
    pub fn is_locally_drained(&self) -> bool {
        self.session.phase == SessionPhase::Established
            && self.session.release.is_none()
            && self.pending_transport.is_none()
            && !self.pending_input
            && !self.session.reassembler.is_receiving()
            && self.cotp.is_locally_drained()
    }
    /// Starts initiating COTP negotiation.
    /// # Errors
    /// Role, phase, encoding or queue capacity.
    pub fn begin<E>(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        tpdu_size_exponent: Option<u8>,
    ) -> Result<(), SessionRunnerError<E>> {
        self.cotp
            .begin(calling_tsap, called_tsap, tpdu_size_exponent)
            .map_err(SessionRunnerError::Cotp)
    }
    /// Processes one lower TPDU; failing complete Session input is retained for retry.
    /// A failed CONNECT queue after COTP establishment is retried before reading more input.
    /// # Errors
    /// Transport, framing, semantics, bounds, negotiation or transmit admission.
    pub fn process_next_borrowed<E>(
        &mut self,
    ) -> Result<Option<BorrowedSessionEvent<'_>>, SessionRunnerError<E>> {
        if self.pending_transport.is_none() && !self.pending_input {
            match self.cotp.process_step().map_err(SessionRunnerError::Cotp)? {
                Some(crate::cotp::Step::Established(connection)) => {
                    self.session.phase = SessionPhase::Idle;
                    self.pending_transport = Some(connection);
                }
                Some(crate::cotp::Step::Data) => self.pending_input = true,
                None => return Ok(None),
            }
        }
        if let Some(connection) = self.pending_transport {
            if self.role() == SessionRole::Initiator {
                self.cotp
                    .queue_tsdu(&self.session.connection)
                    .map_err(SessionRunnerError::Cotp)?;
                self.session.phase = SessionPhase::AwaitingAccept;
            }
            self.pending_transport = None;
            return Ok(Some(BorrowedSessionEvent::TransportEstablished(connection)));
        }
        let event = self.session.process_tsdu(self.cotp.completed_data())?;
        self.pending_input = false;
        Ok(event)
    }
    /// Discard a failing complete Session TSDU explicitly, retaining any valid SSDU prefix.
    /// Does not skip a pending transport-established event.
    pub fn discard_pending_tsdu(&mut self) -> bool {
        let pending = self.pending_input;
        self.pending_input = false;
        pending
    }
    /// Check whether an SSDU of the given length fits an empty transport queue.
    /// Includes Session headers and all negotiated COTP fragments.
    ///
    /// # Errors
    /// Session phase, SSDU/TSDU limits or framed queue capacity.
    pub fn check_empty_transmit_queue<E>(
        &self,
        length: usize,
    ) -> Result<(), SessionRunnerError<E>> {
        let state = &self.session;
        if state.phase != SessionPhase::Established || state.release.is_some() {
            return Err(SessionRunnerError::UnexpectedPhase {
                actual: state.phase,
            });
        }
        if state.config.give_tokens_prefix {
            state.check_control_size(length)?;
            return self
                .cotp
                .check_empty_transmit_queue(core::iter::once(length + 4))
                .map_err(SessionRunnerError::Cotp);
        }
        if length > state.config.maximum_ssdu_len {
            return Err(SessionRunnerError::Data(SessionDataError::SsduTooLarge {
                maximum: state.config.maximum_ssdu_len,
                actual: length,
            }));
        }
        let maximum = state.config.maximum_segment_payload;
        if maximum == 0 && length != 0 {
            return Err(SessionRunnerError::Data(
                SessionDataError::ZeroSegmentPayload,
            ));
        }
        let count = length.div_ceil(maximum.max(1)).max(1);
        let lengths = (0..count).map(|index| (length - index * maximum).min(maximum) + 5);
        self.cotp
            .check_empty_transmit_queue(lengths)
            .map_err(SessionRunnerError::Cotp)
    }

    /// Queues all Session and COTP segments atomically without temporary segment collections.
    /// # Errors
    /// Phase, SSDU bounds, TSDU bounds or total transmit capacity.
    pub fn queue_ssdu<E>(&mut self, ssdu: &[u8]) -> Result<(), SessionRunnerError<E>> {
        let state = &self.session;
        if state.phase != SessionPhase::Established || state.release.is_some() {
            return Err(SessionRunnerError::UnexpectedPhase {
                actual: state.phase,
            });
        }
        if state.config.give_tokens_prefix {
            state.check_control_size(ssdu.len())?;
            self.cotp
                .queue_tsdu_parts(core::iter::once(TsduParts {
                    prefix: [1, 0, 1, 0, 0],
                    prefix_len: 4,
                    data: ssdu,
                }))
                .map_err(SessionRunnerError::Cotp)
        } else {
            if ssdu.len() > state.config.maximum_ssdu_len {
                return Err(SessionRunnerError::Data(SessionDataError::SsduTooLarge {
                    maximum: state.config.maximum_ssdu_len,
                    actual: ssdu.len(),
                }));
            }
            let plan = SegmentedSsdu::new(ssdu, state.config.maximum_segment_payload)
                .map_err(SessionRunnerError::Data)?;
            self.cotp
                .queue_tsdu_parts(plan.map(|segment| {
                    let enclosure = segment.enclosure.unwrap_or(crate::Enclosure::COMPLETE);
                    TsduParts {
                        prefix: [
                            1,
                            3,
                            25,
                            1,
                            u8::from(enclosure.beginning) | (u8::from(enclosure.end) << 1),
                        ],
                        prefix_len: 5,
                        data: segment.user_information,
                    }
                }))
                .map_err(SessionRunnerError::Cotp)
        }
    }
    /// Accepts the retained CONNECT; handshake commits only after ACCEPT queue admission.
    /// # Errors
    /// Phase, negotiation, encoding/scratch size or lower transmit capacity.
    pub fn accept_connect<E>(
        &mut self,
        responding_selector: Option<&[u8]>,
        user_data: Option<&[u8]>,
    ) -> Result<EstablishedSession, SessionRunnerError<E>> {
        let state = &mut self.session;
        if state.phase != SessionPhase::AwaitingResponse {
            return Err(SessionRunnerError::UnexpectedPhase {
                actual: state.phase,
            });
        }
        let connect = decode_session_connection(
            &decode_spdu(&state.connection).map_err(SessionRunnerError::Decode)?,
        )
        .map_err(SessionRunnerError::Connection)?;
        let Handshake::Responder(next) = &mut state.handshake else {
            return Err(SessionRunnerError::UnexpectedEvent);
        };
        let mut candidate = next.clone();
        let mut established = None;
        encode_output(&mut state.transmit_session, |output| {
            candidate
                .accept_connect_into(
                    &connect,
                    state.config.supported_protocol_options,
                    state.config.supported_versions,
                    state.config.supported_requirements,
                    responding_selector,
                    user_data,
                    output,
                )
                .map(|(session, length)| {
                    established = Some(session);
                    length
                })
                .map_err(handshake_error)
        })?;
        self.cotp
            .queue_tsdu(&state.transmit_session)
            .map_err(SessionRunnerError::Cotp)?;
        *next = candidate;
        state.connection.clear();
        state.phase = SessionPhase::Established;
        established.ok_or(SessionRunnerError::UnexpectedEvent)
    }
}
impl<B: Buffer> SessionCore<B> {
    const fn role(&self) -> SessionRole {
        match self.handshake {
            Handshake::Initiator(_) => SessionRole::Initiator,
            Handshake::Responder(_) => SessionRole::Responder,
        }
    }
    fn check_control_size<E>(&self, length: usize) -> Result<(), SessionRunnerError<E>> {
        let maximum = self
            .config
            .maximum_ssdu_len
            .min(self.config.maximum_segment_payload);
        if length > maximum {
            Err(SessionRunnerError::Data(SessionDataError::SsduTooLarge {
                maximum,
                actual: length,
            }))
        } else {
            Ok(())
        }
    }
    fn process_tsdu<'a, E>(
        &'a mut self,
        data: &'a [u8],
    ) -> Result<Option<BorrowedSessionEvent<'a>>, SessionRunnerError<E>> {
        if data.first() == Some(&25) {
            return self.receive_abort(data);
        }
        if self.config.give_tokens_prefix && matches!(data.first(), Some(8..=10)) {
            return self.receive_release(data);
        }
        if self.release.is_some() {
            return Err(SessionRunnerError::UnexpectedEvent);
        }
        let data = if self.phase == SessionPhase::Established && self.config.give_tokens_prefix {
            if !data.starts_with(&[1, 0, 1, 0]) {
                return Err(SessionRunnerError::UnexpectedEvent);
            }
            &data[2..]
        } else {
            data
        };
        let spdu = decode_spdu(data).map_err(SessionRunnerError::Decode)?;
        match self.phase {
            SessionPhase::Idle => {
                if self.role() != SessionRole::Responder {
                    return Err(SessionRunnerError::UnexpectedEvent);
                }
                let connect =
                    decode_session_connection(&spdu).map_err(SessionRunnerError::Connection)?;
                if connect.kind != crate::SpduKind::Connect {
                    return Err(SessionRunnerError::Handshake(
                        SessionHandshakeError::UnexpectedSpduKind(connect.kind),
                    ));
                }
                if data.len() > self.connection.limit() {
                    return Err(SessionRunnerError::OutputTooSmall {
                        available: self.connection.limit(),
                        required: data.len(),
                    });
                }
                self.connection.clear();
                self.connection.extend_from_slice(data);
                self.phase = SessionPhase::AwaitingResponse;
                Ok(Some(BorrowedSessionEvent::ConnectReceived {
                    user_data: connect.user_data,
                }))
            }
            SessionPhase::AwaitingAccept => {
                let Handshake::Initiator(next) = &mut self.handshake else {
                    return Err(SessionRunnerError::UnexpectedEvent);
                };
                let accept =
                    decode_session_connection(&spdu).map_err(SessionRunnerError::Connection)?;
                let session = next
                    .accept(&accept)
                    .map_err(SessionRunnerError::Handshake)?;
                self.connection.clear();
                self.phase = SessionPhase::Established;
                Ok(Some(BorrowedSessionEvent::Established {
                    session,
                    user_data: accept.user_data,
                }))
            }
            SessionPhase::Established => self
                .reassembler
                .accept_borrowed(decode_session_data(&spdu).map_err(SessionRunnerError::Data)?)
                .map(|data| data.map(BorrowedSessionEvent::Data))
                .map_err(SessionRunnerError::Data),
            _ => Err(SessionRunnerError::UnexpectedEvent),
        }
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{TpktReceiveStatus, TpktTransmitStatus};
    use core::convert::Infallible;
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
            maximum_pending_transmit: 2_048,
        }
    }

    fn drain(sender: &mut SessionRunner, chunk: usize) -> Wire {
        let mut wire = Wire {
            chunk,
            ..Wire::default()
        };
        loop {
            match sender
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

    fn next_event(receiver: &mut SessionRunner, wire: &mut Wire) -> SessionEvent {
        loop {
            if let Some(event) = receiver
                .process_next::<Infallible>()
                .expect("process event")
            {
                return event;
            }
            assert_ne!(
                receiver
                    .cotp_mut()
                    .framing_mut()
                    .pump_receive(wire, context())
                    .expect("receive"),
                TpktReceiveStatus::WouldBlock,
                "wire exhausted before event"
            );
        }
    }

    #[test]
    fn establishes_session_and_reassembles_segmented_ssdu() {
        data_cycle(false);
        data_cycle(true);
    }

    fn data_cycle(give_tokens_prefix: bool) {
        let config = SessionRunnerConfig {
            give_tokens_prefix,
            maximum_ssdu_len: 512,
            maximum_segment_payload: if give_tokens_prefix { 256 } else { 64 },
            ..SessionRunnerConfig::default()
        };
        let connect = SessionConnectionOptions {
            protocol_options: 0,
            version: 2,
            session_requirements: Some(2),
            calling_selector: Some(&[0, 1]),
            called_selector: Some(&[0, 1]),
            user_data: None,
        };
        let mut client = SessionRunner::initiator::<Infallible>(
            0x1111,
            framing_limits(),
            1_024,
            config,
            connect,
        )
        .expect("client");
        let mut server =
            SessionRunner::responder::<Infallible>(0x2222, framing_limits(), 1_024, config)
                .expect("server");
        client
            .begin::<Infallible>(Some(&[1, 0]), Some(&[1, 2]), Some(7))
            .expect("start COTP");

        let mut cr = drain(&mut client, 2);
        assert!(matches!(
            next_event(&mut server, &mut cr),
            SessionEvent::TransportEstablished(_)
        ));
        let mut cc = drain(&mut server, 3);
        assert!(matches!(
            next_event(&mut client, &mut cc),
            SessionEvent::TransportEstablished(_)
        ));
        let mut connect_wire = drain(&mut client, 5);
        assert_eq!(
            next_event(&mut server, &mut connect_wire),
            SessionEvent::ConnectReceived { user_data: None }
        );
        let server_session = server
            .accept_connect::<Infallible>(Some(&[0, 1]), Some(&[0x31, 0]))
            .expect("accept Session CONNECT");
        assert_eq!(server_session.version, 2);
        let mut accept_wire = drain(&mut server, 7);
        let event = next_event(&mut client, &mut accept_wire);
        let summary = std::format!("{event:?}");
        assert!(summary.contains("user_data_len: Some(2)"));
        assert!(!summary.contains("user_data:"));
        assert!(matches!(
            event,
            SessionEvent::Established {
                session: EstablishedSession { version: 2, .. },
                user_data: Some(_)
            }
        ));
        assert_eq!(client.phase(), SessionPhase::Established);
        assert_eq!(server.phase(), SessionPhase::Established);

        let payload: Vec<u8> = (0_u16..200)
            .map(|value| u8::try_from(value).expect("test byte"))
            .collect();
        client
            .queue_ssdu::<Infallible>(&payload)
            .expect("queue SSDU");
        let mut data_wire = drain(&mut client, usize::MAX);
        if give_tokens_prefix {
            assert!(
                data_wire
                    .bytes
                    .windows(4)
                    .any(|value| value == [1, 0, 1, 0])
            );
            assert!(client.queue_ssdu::<Infallible>(&[0; 257]).is_err());
            assert!(
                server
                    .process_session_tsdu::<Infallible>(&[1, 0, 1])
                    .is_err()
            );
            assert!(
                server
                    .process_session_tsdu::<Infallible>(&[1, 0, 1, 1, 0])
                    .is_err()
            );
            assert!(
                server
                    .process_session_tsdu::<Infallible>(&[1, 3, 25, 1, 3, 0])
                    .is_err()
            );
        }
        assert_eq!(
            next_event(&mut server, &mut data_wire),
            SessionEvent::Data(payload)
        );
        if give_tokens_prefix {
            release_cycle(&mut client, &mut server);
        }
    }

    #[test]
    fn rejects_zero_limits_and_data_before_establishment() {
        let invalid = SessionRunnerConfig {
            maximum_segment_payload: 0,
            ..SessionRunnerConfig::default()
        };
        assert!(matches!(
            SessionRunner::responder::<Infallible>(1, framing_limits(), 512, invalid),
            Err(SessionRunnerError::InvalidDataLimit)
        ));
        let mut server = SessionRunner::responder::<Infallible>(
            1,
            framing_limits(),
            512,
            SessionRunnerConfig::default(),
        )
        .expect("server");
        assert_eq!(
            server.queue_ssdu::<Infallible>(b"early"),
            Err(SessionRunnerError::UnexpectedPhase {
                actual: SessionPhase::Transport
            })
        );
    }
    fn release_cycle(client: &mut SessionRunner, server: &mut SessionRunner) {
        use SessionReleaseKind::{Disconnect, Finish, NotFinished};
        assert!(
            server
                .queue_release::<Infallible>(Disconnect, b"no request")
                .is_err()
        );
        assert!(
            client
                .queue_release::<Infallible>(Finish, &[0; 257])
                .is_err()
        );
        assert_eq!(client.session.release, None);
        for bad in [
            &[9, 0][..],             // missing user data
            &[9, 4, 193, 0, 193, 0], // duplicate PI
            &[9, 2, 194, 0],         // unknown PI
            &[9, 2, 193, 0, 0],      // trailing bytes
            &[9, 3, 193, 2, 0],      // truncated PI
            &[10, 2, 193, 0],        // unsolicited disconnect
        ] {
            assert!(server.process_session_tsdu::<Infallible>(bad).is_err());
            assert_eq!(server.session.release, None);
        }
        client
            .queue_release::<Infallible>(Finish, &[0x62, 0])
            .unwrap();
        assert!(client.queue_release::<Infallible>(Finish, &[]).is_err());
        assert!(client.queue_ssdu::<Infallible>(b"late").is_err());
        let mut finish = drain(client, 1);
        assert!(
            finish
                .bytes
                .windows(6)
                .any(|value| value == [9, 4, 193, 2, 0x62, 0])
        );
        assert_eq!(
            next_event(server, &mut finish),
            SessionEvent::Release {
                kind: Finish,
                data: vec![0x62, 0]
            }
        );
        assert!(server.queue_ssdu::<Infallible>(b"late").is_err());
        server
            .queue_release::<Infallible>(NotFinished, &[0x63, 0])
            .unwrap();
        let mut refusal = drain(server, 2);
        assert_eq!(
            next_event(client, &mut refusal),
            SessionEvent::Release {
                kind: NotFinished,
                data: vec![0x63, 0]
            }
        );
        assert_eq!(client.session.release, None);
        assert_eq!(server.session.release, None);
        client.queue_ssdu::<Infallible>(b"resumed").unwrap();
        let mut data = drain(client, 3);
        assert_eq!(
            next_event(server, &mut data),
            SessionEvent::Data(b"resumed".to_vec())
        );
        // Extended Session LI lengths and COTP fragmentation survive release too.
        client
            .queue_release::<Infallible>(Finish, &[0x62; 256])
            .unwrap();
        let mut finish = drain(client, 3);
        assert_eq!(
            next_event(server, &mut finish),
            SessionEvent::Release {
                kind: Finish,
                data: vec![0x62; 256]
            }
        );
        server
            .queue_release::<Infallible>(Disconnect, &[0x63, 0])
            .unwrap();
        let mut disconnect = drain(server, 1);
        assert!(
            disconnect
                .bytes
                .windows(6)
                .any(|value| value == [10, 4, 193, 2, 0x63, 0])
        );
        assert_eq!(
            next_event(client, &mut disconnect),
            SessionEvent::Release {
                kind: Disconnect,
                data: vec![0x63, 0]
            }
        );
        assert!(client.queue_ssdu::<Infallible>(b"closed").is_err());
        assert!(server.queue_ssdu::<Infallible>(b"closed").is_err());
        assert!(
            client
                .process_session_tsdu::<Infallible>(&[10, 2, 193, 0])
                .is_err()
        );
    }
}
