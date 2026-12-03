//! Bounded COTP class-0 connection and data runner.
//!
//! Standard baseline: ITU-T X.224 (11/1995), Amendment 1 (08/1997), and RFC 1006
//! (May 1987), updated by RFC 2126 (March 1997).
//! Verification: `OPEN-NORMATIVE`.

use crate::stream::{BorrowedBuffer, storage::Buffer};
use crate::{
    DecodeError, EstablishedConnection, HandshakeError, HandshakeSliceError, InitiatorHandshake,
    ResponderHandshake, TpktStreamError, TpktStreamLimitError, TpktStreamLimits, TpktStreamState,
    decode_connection_tpdu, decode_data_tpdu,
};
#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};

const DATA_HEADER_LEN: usize = 3;

/// Local class-0 endpoint role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CotpRole {
    /// Sends CR and validates CC.
    Initiator,
    /// Validates CR and sends CC.
    Responder,
}

/// Observable runner phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CotpPhase {
    /// Initiator has not started, or responder awaits CR.
    Idle,
    /// Initiator awaits CC.
    AwaitingConfirm,
    /// Class-0 transport is established.
    Established,
}

/// Event produced after one complete framed TPDU is consumed.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum CotpEvent {
    /// Connection negotiation completed.
    Established(EstablishedConnection),
    /// One complete reassembled TSDU.
    Data(Vec<u8>),
}

/// Runner configuration or protocol failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CotpRunnerError<E> {
    /// Invalid incremental framing limits.
    FramingLimits(TpktStreamLimitError),
    /// Reassembled TSDU limit must be non-zero.
    ZeroMaximumTsdu,
    /// Caller reassembly storage is smaller than the configured TSDU bound.
    TsduStorageTooSmall {
        /// Available buffer octets.
        available: usize,
        /// Required buffer octets.
        required: usize,
    },
    /// Fixed connection scratch storage was insufficient for the encoded handshake.
    HandshakeOutput(HandshakeSliceError),
    /// Incremental stream failure.
    Stream(TpktStreamError<E>),
    /// COTP decoding failed.
    Decode(DecodeError),
    /// Class-0 negotiation failed.
    Handshake(HandshakeError),
    /// Operation is invalid in the current phase.
    UnexpectedPhase {
        /// Actual runner phase.
        actual: CotpPhase,
    },
    /// TPDU kind does not match the phase or endpoint role.
    UnexpectedTpdu,
    /// A non-final Data TPDU contained no user data.
    EmptyNonFinalData,
    /// Received Data TPDU exceeds the negotiated maximum.
    TpduTooLarge {
        /// Negotiated byte limit.
        maximum: usize,
        /// Received TPDU length.
        actual: usize,
    },
    /// Reassembled or outgoing TSDU exceeds its configured bound.
    TsduTooLarge {
        /// Configured maximum.
        maximum: usize,
        /// Resulting size.
        actual: usize,
    },
}

impl<E: Display> Display for CotpRunnerError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::FramingLimits(error) => write!(formatter, "invalid framing limits: {error}"),
            Self::TsduStorageTooSmall {
                available,
                required,
            } => write!(
                formatter,
                "COTP TSDU storage {available} is smaller than {required}"
            ),
            Self::HandshakeOutput(error) => {
                write!(formatter, "COTP handshake output error: {error}")
            }
            Self::ZeroMaximumTsdu => formatter.write_str("maximum COTP TSDU length is zero"),
            Self::Stream(error) => write!(formatter, "COTP stream error: {error}"),
            Self::Decode(error) => write!(formatter, "COTP decode error: {error}"),
            Self::Handshake(error) => write!(formatter, "COTP handshake error: {error}"),
            Self::UnexpectedPhase { actual } => {
                write!(formatter, "COTP operation is invalid in phase {actual:?}")
            }
            Self::UnexpectedTpdu => formatter.write_str("unexpected COTP TPDU"),
            Self::EmptyNonFinalData => formatter.write_str("non-final COTP Data TPDU is empty"),
            Self::TpduTooLarge { maximum, actual } => write!(
                formatter,
                "COTP TPDU length {actual} exceeds negotiated maximum {maximum}"
            ),
            Self::TsduTooLarge { maximum, actual } => {
                write!(
                    formatter,
                    "COTP TSDU length {actual} exceeds maximum {maximum}"
                )
            }
        }
    }
}

impl<E: Error + 'static> Error for CotpRunnerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FramingLimits(error) => Some(error),
            Self::Stream(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::HandshakeOutput(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Handshake {
    Initiator(InitiatorHandshake),
    Responder(ResponderHandshake),
}

/// Caller-owned frame queues and TSDU reassembly storage.
pub struct CotpBuffers<'a> {
    /// At least the configured complete packet bound.
    pub receive_frame: &'a mut [u8],
    /// At least the configured pending transmit bound.
    pub transmit_frame: &'a mut [u8],
    /// At least the configured complete TSDU bound.
    pub receive_tsdu: &'a mut [u8],
}
impl core::fmt::Debug for CotpBuffers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CotpBuffers")
            .field("receive_frame_octets", &self.receive_frame.len())
            .field("transmit_frame_octets", &self.transmit_frame.len())
            .field("receive_tsdu_octets", &self.receive_tsdu.len())
            .finish()
    }
}
/// Borrowed result; data is valid until another mutable call on the runner.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedCotpEvent<'a> {
    /// Negotiation completed.
    Established(EstablishedConnection),
    /// A complete TSDU, borrowed from runner storage.
    Data(&'a [u8]),
}
#[cfg(feature = "alloc")]
impl fmt::Debug for CotpEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let view = match self {
            Self::Established(connection) => BorrowedCotpEvent::Established(*connection),
            Self::Data(bytes) => BorrowedCotpEvent::Data(bytes),
        };
        fmt::Debug::fmt(&view, f)
    }
}
impl fmt::Debug for BorrowedCotpEvent<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Established(connection) => {
                f.debug_tuple("Established").field(connection).finish()
            }
            Self::Data(bytes) => f
                .debug_struct("Data")
                .field("encoded_len", &bytes.len())
                .finish(),
        }
    }
}
/// Existing owned runner and owned event API.
#[cfg(feature = "alloc")]
pub type CotpRunner = CotpRunnerState<Vec<u8>>;
/// Allocation-free class-0 runner over caller-owned frame/TSDU buffers.
/// The ByteStream adapter and application decide their own allocation/wait policy.
/// ```
/// use openiec61850_osi::{BorrowedCotpRunner, CotpBuffers, CotpPhase, TpktStreamLimits};
/// let mut receive_frame = [0; 512];
/// let mut transmit_frame = [0; 1024];
/// let mut receive_tsdu = [0; 512];
/// let limits = TpktStreamLimits { maximum_packet_len: 512, maximum_pending_transmit: 1024 };
/// let buffers = CotpBuffers { receive_frame: &mut receive_frame, transmit_frame: &mut transmit_frame, receive_tsdu: &mut receive_tsdu };
/// let mut runner = BorrowedCotpRunner::initiator::<core::convert::Infallible>(1, limits, 512, buffers).unwrap();
/// runner.begin::<core::convert::Infallible>(None, None, Some(7)).unwrap();
/// assert_eq!(runner.phase(), CotpPhase::AwaitingConfirm);
/// // Pump framing_mut() over an injected ByteStream and consume process_next() events.
/// let buffers = runner.into_buffers();
/// let next = BorrowedCotpRunner::responder::<core::convert::Infallible>(2, limits, 512, buffers).unwrap();
/// assert_eq!(next.phase(), CotpPhase::Idle);
/// ```
pub type BorrowedCotpRunner<'a> = CotpRunnerState<BorrowedBuffer<'a>>;
/// Common connection, segmentation and reassembly implementation.
#[derive(Debug)]
pub struct CotpRunnerState<B> {
    framing: TpktStreamState<B>,
    handshake: Handshake,
    phase: CotpPhase,
    established: Option<EstablishedConnection>,
    maximum_tsdu_len: usize,
    maximum_size_exponent: u8,
    extended_peer_size_offers: bool,
    receive_tsdu: B,
    completed: bool,
}
#[derive(Clone, Copy)]
pub(crate) enum Step {
    Established(EstablishedConnection),
    Data,
}
fn handshake_output_error<E>(error: HandshakeSliceError) -> CotpRunnerError<E> {
    match error {
        HandshakeSliceError::Invalid(error) => CotpRunnerError::Handshake(error),
        other @ HandshakeSliceError::BufferTooSmall { .. } => {
            CotpRunnerError::HandshakeOutput(other)
        }
    }
}

#[cfg(feature = "alloc")]
impl CotpRunnerState<Vec<u8>> {
    /// Creates an idle initiating endpoint.
    ///
    /// # Errors
    ///
    /// Returns framing-limit, TSDU-limit, or local-reference validation failures.
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
    ) -> Result<Self, CotpRunnerError<E>> {
        let handshake =
            InitiatorHandshake::new(local_reference).map_err(CotpRunnerError::Handshake)?;
        Self::new(
            Handshake::Initiator(handshake),
            framing_limits,
            maximum_tsdu_len,
        )
    }

    /// Creates an idle responding endpoint.
    ///
    /// # Errors
    ///
    /// Returns framing-limit, TSDU-limit, or local-reference validation failures.
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
    ) -> Result<Self, CotpRunnerError<E>> {
        let handshake =
            ResponderHandshake::new(local_reference).map_err(CotpRunnerError::Handshake)?;
        Self::new(
            Handshake::Responder(handshake),
            framing_limits,
            maximum_tsdu_len,
        )
    }

    fn new<E>(
        handshake: Handshake,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
    ) -> Result<Self, CotpRunnerError<E>> {
        if maximum_tsdu_len == 0 {
            return Err(CotpRunnerError::ZeroMaximumTsdu);
        }
        Ok(Self {
            framing: crate::TpktStream::new(framing_limits)
                .map_err(CotpRunnerError::FramingLimits)?,
            handshake,
            phase: CotpPhase::Idle,
            established: None,
            maximum_tsdu_len,
            maximum_size_exponent: (framing_limits.maximum_packet_len - 4).ilog2().min(11) as u8,
            extended_peer_size_offers: false,
            receive_tsdu: Vec::new(),
            completed: false,
        })
    }

    /// Consume one TPDU and return the existing owned event representation.
    /// # Errors
    /// Framing, negotiation, decoding or TSDU bounds; failing input remains unconsumed.
    pub fn process_next<E>(&mut self) -> Result<Option<CotpEvent>, CotpRunnerError<E>> {
        Ok(match self.process_step()? {
            Some(Step::Established(connection)) => Some(CotpEvent::Established(connection)),
            Some(Step::Data) => {
                self.completed = false;
                Some(CotpEvent::Data(core::mem::take(&mut self.receive_tsdu)))
            }
            None => None,
        })
    }
}
impl<'a> CotpRunnerState<BorrowedBuffer<'a>> {
    /// Create an idle initiator over caller-owned storage.
    /// # Errors
    /// Invalid reference/limits, zero TSDU bound or insufficient frame/TSDU storage.
    pub fn initiator<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        buffers: CotpBuffers<'a>,
    ) -> Result<Self, CotpRunnerError<E>> {
        Self::new(
            Handshake::Initiator(
                InitiatorHandshake::new(local_reference).map_err(CotpRunnerError::Handshake)?,
            ),
            framing_limits,
            maximum_tsdu_len,
            buffers,
        )
    }
    /// Create an idle responder over caller-owned storage.
    /// # Errors
    /// Invalid reference/limits, zero TSDU bound or insufficient frame/TSDU storage.
    pub fn responder<E>(
        local_reference: u16,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        buffers: CotpBuffers<'a>,
    ) -> Result<Self, CotpRunnerError<E>> {
        Self::new(
            Handshake::Responder(
                ResponderHandshake::new(local_reference).map_err(CotpRunnerError::Handshake)?,
            ),
            framing_limits,
            maximum_tsdu_len,
            buffers,
        )
    }
    fn new<E>(
        handshake: Handshake,
        framing_limits: TpktStreamLimits,
        maximum_tsdu_len: usize,
        buffers: CotpBuffers<'a>,
    ) -> Result<Self, CotpRunnerError<E>> {
        let CotpBuffers {
            receive_frame,
            transmit_frame,
            receive_tsdu,
        } = buffers;
        if maximum_tsdu_len == 0 {
            return Err(CotpRunnerError::ZeroMaximumTsdu);
        }
        if receive_tsdu.len() < maximum_tsdu_len {
            return Err(CotpRunnerError::TsduStorageTooSmall {
                available: receive_tsdu.len(),
                required: maximum_tsdu_len,
            });
        }
        let framing = crate::BorrowedTpktStream::new(framing_limits, receive_frame, transmit_frame)
            .map_err(CotpRunnerError::FramingLimits)?;
        Ok(Self {
            framing,
            handshake,
            phase: CotpPhase::Idle,
            established: None,
            maximum_tsdu_len,
            maximum_size_exponent: (framing_limits.maximum_packet_len - 4).ilog2().min(11) as u8,
            extended_peer_size_offers: false,
            receive_tsdu: BorrowedBuffer::new(receive_tsdu),
            completed: false,
        })
    }
    /// Consume one TPDU; returned TSDU borrows working storage until the next mutable call.
    /// # Errors
    /// Framing, negotiation, decoding or TSDU bounds; failing input remains unconsumed.
    pub fn process_next<E>(&mut self) -> Result<Option<BorrowedCotpEvent<'_>>, CotpRunnerError<E>> {
        self.process_next_borrowed()
    }
    /// Release all original working buffers. Pending data is not cleared or zeroized.
    pub fn into_buffers(self) -> CotpBuffers<'a> {
        let (receive_frame, transmit_frame) = self.framing.into_buffers();
        CotpBuffers {
            receive_frame,
            transmit_frame,
            receive_tsdu: self.receive_tsdu.into_inner(),
        }
    }
}
#[allow(
    private_bounds,
    reason = "private storage policies; supported public aliases provide constructors"
)]
impl<B: Buffer> CotpRunnerState<B> {
    /// Returns the endpoint role.
    #[must_use]
    pub const fn role(&self) -> CotpRole {
        match self.handshake {
            Handshake::Initiator(_) => CotpRole::Initiator,
            Handshake::Responder(_) => CotpRole::Responder,
        }
    }

    /// Returns the current phase.
    #[must_use]
    pub const fn phase(&self) -> CotpPhase {
        self.phase
    }

    /// Allows a responding endpoint to reduce peer offers of 4096/8192 bytes.
    ///
    /// Disabled by default. This provisional MMS peer compatibility option always
    /// confirms a standard class-0 size bounded by the configured TPKT limit.
    /// Strict encoding and initiator confirmation validation remain unchanged.
    ///
    /// # Errors
    ///
    /// Returns a phase error unless this is an idle responder.
    pub fn set_extended_peer_size_offers<E>(
        &mut self,
        enabled: bool,
    ) -> Result<(), CotpRunnerError<E>> {
        if self.phase != CotpPhase::Idle || self.role() != CotpRole::Responder {
            return Err(CotpRunnerError::UnexpectedPhase { actual: self.phase });
        }
        self.extended_peer_size_offers = enabled;
        Ok(())
    }
    /// Returns negotiated connection properties after establishment.
    #[must_use]
    pub const fn established(&self) -> Option<EstablishedConnection> {
        self.established
    }

    /// Exposes framing for non-blocking receive and transmit pumps.
    pub fn framing_mut(&mut self) -> &mut TpktStreamState<B> {
        &mut self.framing
    }
    /// Whether this established local endpoint has no framed RX/TX or unfinished TSDU.
    /// Completed data already delivered to an upper layer is only a retained view. No socket,
    /// driver or peer acknowledgement is inspected; empty non-final fragments still block.
    pub fn is_locally_drained(&self) -> bool {
        self.phase == CotpPhase::Established
            && (self.completed || self.receive_tsdu.is_empty())
            && !self.framing.is_ended()
            && self.framing.pending_receive_len() == 0
            && self.framing.pending_transmit_len() == 0
    }

    /// Queues an initiating CR atomically.
    ///
    /// # Errors
    ///
    /// Returns phase, negotiation, encoding, or transmit-capacity failures.
    pub fn begin<E>(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        tpdu_size_exponent: Option<u8>,
    ) -> Result<(), CotpRunnerError<E>> {
        if self.phase != CotpPhase::Idle {
            return Err(CotpRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let Handshake::Initiator(mut next) = self.handshake else {
            return Err(CotpRunnerError::UnexpectedPhase { actual: self.phase });
        };
        let mut packet = [0; crate::COTP_MAX_CONNECTION_TPDU_LEN + 4];
        let length = next
            .encode_request_into(calling_tsap, called_tsap, tpdu_size_exponent, &mut packet)
            .map_err(handshake_output_error)?;
        self.framing
            .queue_payload(&packet[4..length])
            .map_err(CotpRunnerError::Stream)?;
        self.handshake = Handshake::Initiator(next);
        self.phase = CotpPhase::AwaitingConfirm;
        Ok(())
    }

    /// Consumes one complete framed TPDU and returns an event when negotiation or a TSDU completes.
    ///
    /// # Errors
    ///
    /// Returns framing, decoding, handshake, order, or reassembly-limit failures.
    pub fn process_next_borrowed<E>(
        &mut self,
    ) -> Result<Option<BorrowedCotpEvent<'_>>, CotpRunnerError<E>> {
        Ok(match self.process_step()? {
            Some(Step::Established(connection)) => Some(BorrowedCotpEvent::Established(connection)),
            Some(Step::Data) => Some(BorrowedCotpEvent::Data(&self.receive_tsdu)),
            None => None,
        })
    }
    pub(crate) fn process_step<E>(&mut self) -> Result<Option<Step>, CotpRunnerError<E>> {
        if self.completed {
            self.receive_tsdu.clear();
            self.completed = false;
        }
        let Some(payload) = self
            .framing
            .peek_payload()
            .map_err(CotpRunnerError::Stream)?
        else {
            return Ok(None);
        };
        let event = if self.phase == CotpPhase::Established {
            let maximum = usize::from(
                self.established
                    .ok_or(CotpRunnerError::UnexpectedPhase { actual: self.phase })?
                    .maximum_tpdu_size,
            );
            if payload.len() > maximum {
                return Err(CotpRunnerError::TpduTooLarge {
                    maximum,
                    actual: payload.len(),
                });
            }
            let data = decode_data_tpdu(payload).map_err(CotpRunnerError::Decode)?;
            if !data.end_of_tsd && data.user_data.is_empty() {
                return Err(CotpRunnerError::EmptyNonFinalData);
            }
            let actual = self.receive_tsdu.len().saturating_add(data.user_data.len());
            if actual > self.maximum_tsdu_len {
                return Err(CotpRunnerError::TsduTooLarge {
                    maximum: self.maximum_tsdu_len,
                    actual,
                });
            }
            self.receive_tsdu.extend_from_slice(data.user_data);
            if data.end_of_tsd {
                Some(Step::Data)
            } else {
                None
            }
        } else {
            if !matches!(
                (self.phase, self.handshake),
                (CotpPhase::Idle, Handshake::Responder(_))
                    | (CotpPhase::AwaitingConfirm, Handshake::Initiator(_))
            ) {
                return Err(CotpRunnerError::UnexpectedTpdu);
            }
            if payload.len() > crate::COTP_MAX_CONNECTION_TPDU_LEN {
                return Err(CotpRunnerError::Decode(
                    DecodeError::ConnectionTpduTooLarge(payload.len()),
                ));
            }
            let mut scratch = [0; crate::COTP_MAX_CONNECTION_TPDU_LEN];
            let length = payload.len();
            scratch[..length].copy_from_slice(payload);
            if self.phase == CotpPhase::Idle {
                self.accept_request(&scratch[..length])?
            } else {
                self.accept_confirm(&scratch[..length])?
            }
        };
        let consumed = self
            .framing
            .consume_payload()
            .map_err(CotpRunnerError::Stream)?;
        debug_assert!(consumed);
        self.completed = matches!(event, Some(Step::Data));
        Ok(event)
    }

    /// Queues one TSDU using the minimum number of Data TPDUs, atomically.
    ///
    /// # Errors
    ///
    /// Returns phase, size, or transmit-capacity failures.
    pub fn queue_tsdu<E>(&mut self, tsdu: &[u8]) -> Result<(), CotpRunnerError<E>> {
        self.queue_tsdus(core::slice::from_ref(&tsdu))
    }

    /// Queues several complete TSDUs atomically, segmenting each independently.
    ///
    /// # Errors
    ///
    /// Returns phase, size, or transmit-capacity failures without queuing a partial batch.
    pub fn queue_tsdus<E>(&mut self, tsdus: &[&[u8]]) -> Result<(), CotpRunnerError<E>> {
        self.queue_tsdu_parts(tsdus.iter().copied().map(crate::stream::TsduParts::payload))
    }

    pub(crate) fn completed_data(&self) -> &[u8] {
        &self.receive_tsdu
    }

    pub(crate) fn queue_tsdu_parts<'a, E>(
        &mut self,
        tsdus: impl Iterator<Item = crate::stream::TsduParts<'a>> + Clone,
    ) -> Result<(), CotpRunnerError<E>> {
        let Some(connection) = self.established else {
            return Err(CotpRunnerError::UnexpectedPhase { actual: self.phase });
        };
        let maximum_data = usize::from(connection.maximum_tpdu_size) - DATA_HEADER_LEN;
        for tsdu in tsdus.clone() {
            if tsdu.len() > self.maximum_tsdu_len {
                return Err(CotpRunnerError::TsduTooLarge {
                    maximum: self.maximum_tsdu_len,
                    actual: tsdu.len(),
                });
            }
        }
        self.framing
            .queue_data_tsdus(tsdus, maximum_data)
            .map_err(CotpRunnerError::Stream)
    }

    /// Check whether the specified TSDU lengths fit an empty transport queue.
    /// Does not inspect payloads or alter the current transmit queue.
    ///
    /// # Errors
    /// No established connection, a TSDU exceeds its bound, or the framed batch
    /// exceeds packet or queue capacity.
    pub fn check_empty_transmit_queue<E>(
        &self,
        lengths: impl Iterator<Item = usize> + Clone,
    ) -> Result<(), CotpRunnerError<E>> {
        let Some(connection) = self.established else {
            return Err(CotpRunnerError::UnexpectedPhase { actual: self.phase });
        };
        for actual in lengths.clone() {
            if actual > self.maximum_tsdu_len {
                return Err(CotpRunnerError::TsduTooLarge {
                    maximum: self.maximum_tsdu_len,
                    actual,
                });
            }
        }
        self.framing
            .check_data_transmit_lengths(
                lengths,
                usize::from(connection.maximum_tpdu_size) - DATA_HEADER_LEN,
                0,
            )
            .map_err(CotpRunnerError::Stream)
    }

    fn accept_request<E>(&mut self, payload: &[u8]) -> Result<Option<Step>, CotpRunnerError<E>> {
        let Handshake::Responder(mut next) = self.handshake else {
            return Err(CotpRunnerError::UnexpectedTpdu);
        };
        let request = decode_connection_tpdu(payload).map_err(CotpRunnerError::Decode)?;
        let responding_tsap = request.called_tsap().map_err(CotpRunnerError::Decode)?;
        let mut packet = [0; crate::COTP_MAX_CONNECTION_TPDU_LEN + 4];
        let (established, length) = next
            .accept_request_with_peer_size_extension_into(
                &request,
                responding_tsap,
                Some(self.maximum_size_exponent),
                self.extended_peer_size_offers,
                &mut packet,
            )
            .map_err(handshake_output_error)?;
        self.framing
            .queue_payload(&packet[4..length])
            .map_err(CotpRunnerError::Stream)?;
        self.handshake = Handshake::Responder(next);
        self.established = Some(established);
        self.phase = CotpPhase::Established;
        Ok(Some(Step::Established(established)))
    }

    fn accept_confirm<E>(&mut self, payload: &[u8]) -> Result<Option<Step>, CotpRunnerError<E>> {
        let Handshake::Initiator(mut next) = self.handshake else {
            return Err(CotpRunnerError::UnexpectedTpdu);
        };
        let confirm = decode_connection_tpdu(payload).map_err(CotpRunnerError::Decode)?;
        let established = next
            .accept_confirm(&confirm)
            .map_err(CotpRunnerError::Handshake)?;
        self.handshake = Handshake::Initiator(next);
        self.established = Some(established);
        self.phase = CotpPhase::Established;
        Ok(Some(Step::Established(established)))
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests;
