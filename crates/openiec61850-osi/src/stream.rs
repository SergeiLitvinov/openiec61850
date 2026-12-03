//! Bounded incremental TPKT framing over a non-blocking byte stream.
//!
//! Standard baseline: RFC 1006 (May 1987), updated by RFC 2126 (March 1997).
//! Verification: `OPEN-NORMATIVE`.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_platform::{ByteStream, OperationContext, ReceiveStatus, TransmitStatus};

const HEADER_LEN: usize = 4;
const VERSION: u8 = 3;
const MIN_PACKET_LEN: usize = 7;

/// Hard receive and transmit limits for one streaming TPKT connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TpktStreamLimits {
    /// Maximum complete packet length including the TPKT header.
    pub maximum_packet_len: usize,
    /// Maximum bytes waiting for transmission.
    pub maximum_pending_transmit: usize,
}

impl Default for TpktStreamLimits {
    fn default() -> Self {
        Self {
            maximum_packet_len: usize::from(u16::MAX),
            maximum_pending_transmit: usize::from(u16::MAX) * 2,
        }
    }
}

/// Limit validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpktStreamLimitError {
    /// Packet limit is outside the RFC 1006 representation.
    InvalidPacketLimit(usize),
    /// Caller storage cannot hold the configured receive or transmit bound.
    StorageTooSmall {
        /// Available receive bytes.
        receive_available: usize,
        /// Required receive bytes.
        receive_required: usize,
        /// Available transmit bytes.
        transmit_available: usize,
        /// Required transmit bytes.
        transmit_required: usize,
    },
    /// Transmit queue cannot hold one maximum-sized packet.
    TransmitLimitTooSmall {
        /// Configured queue bound.
        configured: usize,
        /// Minimum required bound.
        required: usize,
    },
}

impl Display for TpktStreamLimitError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPacketLimit(value) => write!(
                formatter,
                "TPKT packet limit {value} is outside {MIN_PACKET_LEN}..=65535"
            ),
            Self::StorageTooSmall {
                receive_available,
                receive_required,
                transmit_available,
                transmit_required,
            } => write!(
                formatter,
                "TPKT storage receive {receive_available}/{receive_required}, transmit {transmit_available}/{transmit_required}"
            ),
            Self::TransmitLimitTooSmall {
                configured,
                required,
            } => write!(
                formatter,
                "TPKT transmit limit {configured} is smaller than packet limit {required}"
            ),
        }
    }
}

impl Error for TpktStreamLimitError {}

/// Incremental framing or transport failure.
#[derive(Eq, PartialEq)]
pub enum TpktStreamError<E> {
    /// Deadline elapsed or cancellation was requested.
    Stopped(openiec61850_platform::OperationStop),
    /// Underlying byte-stream failure.
    Transport(E),
    /// The byte-stream implementation returned an impossible byte count.
    TransportContractViolation,
    /// Peer closed with an incomplete packet retained.
    TruncatedAtEndOfStream {
        /// Retained bytes at close.
        available: usize,
        /// Bytes required for the header or declared packet.
        needed: usize,
    },
    /// TPKT version was not 3.
    InvalidVersion(u8),
    /// Reserved header octet was non-zero.
    NonZeroReserved(u8),
    /// Declared length was smaller than a TPKT plus COTP Data header.
    InvalidPacketLength(usize),
    /// Declared packet exceeded the configured maximum.
    PacketTooLarge {
        /// Configured packet bound.
        maximum: usize,
        /// Peer-declared packet length.
        actual: usize,
    },
    /// Queuing would exceed the bounded transmit queue.
    TransmitQueueFull {
        /// Configured queue bound.
        maximum: usize,
        /// Queue length required by the operation.
        required: usize,
    },
    /// Payload cannot form a representable packet under the configured limit.
    InvalidPayloadLength(usize),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for TpktStreamError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stopped(value_0) => f.debug_tuple("Stopped").field(value_0).finish(),
            Self::Transport(_) => f.debug_tuple("Transport").field(&"[REDACTED]").finish(),
            Self::TransportContractViolation => f.write_str("TransportContractViolation"),
            Self::TruncatedAtEndOfStream { available, needed } => f
                .debug_struct("TruncatedAtEndOfStream")
                .field("available", available)
                .field("needed", needed)
                .finish(),
            Self::InvalidVersion(value_0) => {
                f.debug_tuple("InvalidVersion").field(value_0).finish()
            }
            Self::NonZeroReserved(value_0) => {
                f.debug_tuple("NonZeroReserved").field(value_0).finish()
            }
            Self::InvalidPacketLength(value_0) => {
                f.debug_tuple("InvalidPacketLength").field(value_0).finish()
            }
            Self::PacketTooLarge { maximum, actual } => f
                .debug_struct("PacketTooLarge")
                .field("maximum", maximum)
                .field("actual", actual)
                .finish(),
            Self::TransmitQueueFull { maximum, required } => f
                .debug_struct("TransmitQueueFull")
                .field("maximum", maximum)
                .field("required", required)
                .finish(),
            Self::InvalidPayloadLength(value_0) => f
                .debug_tuple("InvalidPayloadLength")
                .field(value_0)
                .finish(),
        }
    }
}

impl<E: Display> Display for TpktStreamError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped(reason) => write!(formatter, "TPKT operation stopped: {reason:?}"),
            Self::Transport(_) => formatter.write_str("TPKT transport failure"),
            Self::TransportContractViolation => {
                formatter.write_str("byte stream violated its partial-I/O contract")
            }
            Self::TruncatedAtEndOfStream { available, needed } => write!(
                formatter,
                "stream closed with {available} TPKT bytes available, {needed} required"
            ),
            Self::InvalidVersion(value) => write!(formatter, "invalid TPKT version {value}"),
            Self::NonZeroReserved(value) => write!(formatter, "non-zero reserved octet {value}"),
            Self::InvalidPacketLength(value) => write!(formatter, "invalid TPKT length {value}"),
            Self::PacketTooLarge { maximum, actual } => {
                write!(formatter, "TPKT length {actual} exceeds maximum {maximum}")
            }
            Self::TransmitQueueFull { maximum, required } => write!(
                formatter,
                "TPKT transmit queue requires {required} bytes, maximum is {maximum}"
            ),
            Self::InvalidPayloadLength(value) => {
                write!(formatter, "invalid TPKT payload length {value}")
            }
        }
    }
}

impl<E: Error + 'static> Error for TpktStreamError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            _ => None,
        }
    }
}

/// Result of one non-blocking receive pump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpktReceiveStatus {
    /// At least one byte was appended.
    Progress,
    /// No byte is available, or a complete packet awaits consumption.
    WouldBlock,
    /// Peer closed cleanly at a packet boundary.
    EndOfStream,
}

/// Result of one non-blocking transmit pump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpktTransmitStatus {
    /// At least one queued byte was transmitted.
    Progress,
    /// Stream cannot currently accept data.
    WouldBlock,
    /// No data is queued.
    Idle,
}

pub(crate) mod storage;
#[doc(hidden)]
pub use storage::BorrowedBuffer;
use storage::Buffer;

/// Owned bounded incremental TPKT state. Existing constructors retain their API.
#[cfg(feature = "alloc")]
pub type TpktStream = TpktStreamState<Vec<u8>>;

/// Allocation-free incremental TPKT over caller-owned receive/transmit buffers.
/// Consuming/dropping the framer releases both buffers; retained bytes are not zeroized.
/// The adapter controls its own allocation and waiting policy.
/// ```
/// use openiec61850_osi::{BorrowedTpktStream, TpktStreamLimits};
/// let limits = TpktStreamLimits { maximum_packet_len: 64, maximum_pending_transmit: 128 };
/// let mut receive = [0; 64];
/// let mut transmit = [0; 128];
/// let mut framing = BorrowedTpktStream::new(limits, &mut receive, &mut transmit).unwrap();
/// framing.queue_payload::<core::convert::Infallible>(&[2, 0xf0, 0x80]).unwrap();
/// assert_eq!(framing.pending_transmit_len(), 7);
/// let (receive, transmit) = framing.into_buffers();
/// let next = BorrowedTpktStream::new(limits, receive, transmit).unwrap();
/// assert_eq!(next.pending_transmit_len(), 0);
/// ```
pub type BorrowedTpktStream<'a> = TpktStreamState<BorrowedBuffer<'a>>;

/// Common framing state for the supported owned or borrowed buffer profiles.
#[derive(Debug)]
pub struct TpktStreamState<B> {
    limits: TpktStreamLimits,
    receive: B,
    transmit: B,
    transmit_offset: usize,
    ended: bool,
}
fn validate_limits(limits: TpktStreamLimits) -> Result<(), TpktStreamLimitError> {
    if !(MIN_PACKET_LEN..=usize::from(u16::MAX)).contains(&limits.maximum_packet_len) {
        return Err(TpktStreamLimitError::InvalidPacketLimit(
            limits.maximum_packet_len,
        ));
    }
    if limits.maximum_pending_transmit < limits.maximum_packet_len {
        return Err(TpktStreamLimitError::TransmitLimitTooSmall {
            configured: limits.maximum_pending_transmit,
            required: limits.maximum_packet_len,
        });
    }
    Ok(())
}
#[cfg(feature = "alloc")]
impl TpktStreamState<Vec<u8>> {
    /// Creates empty stream state after validating limits.
    ///
    /// # Errors
    ///
    /// Returns [`TpktStreamLimitError`] for non-representable or inconsistent limits.
    pub fn new(limits: TpktStreamLimits) -> Result<Self, TpktStreamLimitError> {
        validate_limits(limits)?;
        Ok(Self {
            limits,
            receive: Vec::with_capacity(limits.maximum_packet_len),
            transmit: Vec::new(),
            transmit_offset: 0,
            ended: false,
        })
    }
}
impl<'a> TpktStreamState<BorrowedBuffer<'a>> {
    /// Adopt caller-owned storage without allocating or clearing its bytes.
    /// Logical receive/transmit queues start empty.
    /// # Errors
    /// Invalid limits or buffers smaller than their respective configured bounds.
    pub fn new(
        limits: TpktStreamLimits,
        receive: &'a mut [u8],
        transmit: &'a mut [u8],
    ) -> Result<Self, TpktStreamLimitError> {
        validate_limits(limits)?;
        if receive.len() < limits.maximum_packet_len
            || transmit.len() < limits.maximum_pending_transmit
        {
            return Err(TpktStreamLimitError::StorageTooSmall {
                receive_available: receive.len(),
                receive_required: limits.maximum_packet_len,
                transmit_available: transmit.len(),
                transmit_required: limits.maximum_pending_transmit,
            });
        }
        Ok(Self {
            limits,
            receive: BorrowedBuffer::new(receive),
            transmit: BorrowedBuffer::new(transmit),
            transmit_offset: 0,
            ended: false,
        })
    }
    /// Return original working buffers, including any bytes no longer logically queued.
    pub fn into_buffers(self) -> (&'a mut [u8], &'a mut [u8]) {
        (self.receive.into_inner(), self.transmit.into_inner())
    }
}
// Only the two crate-provided storage profiles can instantiate the common pump.
#[allow(
    private_bounds,
    reason = "storage policy is private; public aliases provide supported constructors"
)]
// An inline Session header plus borrowed user bytes, one logical COTP TSDU.
#[derive(Clone, Copy)]
pub(crate) struct TsduParts<'a> {
    pub prefix: [u8; 5],
    pub prefix_len: usize,
    pub data: &'a [u8],
}
impl<'a> TsduParts<'a> {
    pub(crate) fn payload(data: &'a [u8]) -> Self {
        Self {
            prefix: [0; 5],
            prefix_len: 0,
            data,
        }
    }
    pub(crate) fn len(self) -> usize {
        self.prefix_len.saturating_add(self.data.len())
    }
}

#[allow(
    private_bounds,
    reason = "storage implementations are sealed behind public owned/borrowed aliases"
)]
impl<B: Buffer> TpktStreamState<B> {
    /// Returns retained receive bytes.
    #[must_use]
    pub fn pending_receive_len(&self) -> usize {
        self.receive.len()
    }

    /// Returns bytes still waiting for transmission.
    #[must_use]
    pub fn pending_transmit_len(&self) -> usize {
        self.transmit.len() - self.transmit_offset
    }

    /// Returns whether orderly peer close was observed.
    #[must_use]
    pub const fn is_ended(&self) -> bool {
        self.ended
    }

    /// Performs at most one non-blocking receive into bounded storage.
    ///
    /// # Errors
    ///
    /// Returns stop, transport, malformed-header, oversize, or truncated-close failures.
    pub fn pump_receive<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktReceiveStatus, TpktStreamError<S::Error>> {
        context.checkpoint().map_err(TpktStreamError::Stopped)?;
        if self.ended {
            return Ok(TpktReceiveStatus::EndOfStream);
        }
        self.validate_header()?;
        let target = self.current_target_len()?;
        if self.receive.len() >= target {
            return Ok(TpktReceiveStatus::WouldBlock);
        }
        let remaining = target - self.receive.len();
        let start = self.receive.len();
        self.receive.resize(start + remaining, 0);
        match stream.receive(&mut self.receive[start..]) {
            Ok(ReceiveStatus::Data(length)) => {
                if length == 0 || length > remaining {
                    self.receive.truncate(start);
                    return Err(TpktStreamError::TransportContractViolation);
                }
                self.receive.truncate(start + length);
                self.validate_header()?;
                context.checkpoint().map_err(TpktStreamError::Stopped)?;
                Ok(TpktReceiveStatus::Progress)
            }
            Ok(ReceiveStatus::WouldBlock) => {
                self.receive.truncate(start);
                Ok(TpktReceiveStatus::WouldBlock)
            }
            Ok(ReceiveStatus::EndOfStream) => {
                self.receive.truncate(start);
                self.ended = true;
                if self.receive.is_empty() {
                    Ok(TpktReceiveStatus::EndOfStream)
                } else {
                    Err(TpktStreamError::TruncatedAtEndOfStream {
                        available: self.receive.len(),
                        needed: self.current_target_len()?,
                    })
                }
            }
            Err(error) => {
                self.receive.truncate(start);
                Err(TpktStreamError::Transport(error))
            }
        }
    }

    /// Returns the next complete payload without consuming it.
    ///
    /// # Errors
    ///
    /// Returns malformed-header or configured-size failures.
    pub fn peek_payload<E>(&self) -> Result<Option<&[u8]>, TpktStreamError<E>> {
        if self.receive.len() < HEADER_LEN {
            return Ok(None);
        }
        self.validate_header()?;
        let packet_len = self.declared_packet_len();
        if self.receive.len() < packet_len {
            return Ok(None);
        }
        Ok(Some(&self.receive[HEADER_LEN..packet_len]))
    }

    /// Consumes exactly one complete packet, returning false if none is available.
    ///
    /// # Errors
    ///
    /// Returns malformed-header or configured-size failures.
    pub fn consume_payload<E>(&mut self) -> Result<bool, TpktStreamError<E>> {
        if self.peek_payload()?.is_none() {
            return Ok(false);
        }
        let packet_len = self.declared_packet_len();
        self.receive.drain_prefix(packet_len);
        Ok(true)
    }

    /// Queues one payload atomically under the transmit bound.
    ///
    /// # Errors
    ///
    /// Returns invalid-payload or transmit-capacity failure without changing the queue.
    pub fn queue_payload<E>(&mut self, payload: &[u8]) -> Result<(), TpktStreamError<E>> {
        self.queue_payloads(core::slice::from_ref(&payload))
    }

    /// Queues multiple payloads atomically under the transmit bound.
    ///
    /// # Errors
    ///
    /// Returns invalid-payload or transmit-capacity failure without changing the queue.
    pub fn queue_payloads<E>(&mut self, payloads: &[&[u8]]) -> Result<(), TpktStreamError<E>> {
        let mut additional = 0usize;
        for payload in payloads {
            let packet_len = payload
                .len()
                .checked_add(HEADER_LEN)
                .filter(|length| (MIN_PACKET_LEN..=self.limits.maximum_packet_len).contains(length))
                .and_then(|length| u16::try_from(length).ok())
                .ok_or(TpktStreamError::InvalidPayloadLength(payload.len()))?;
            additional = additional.saturating_add(usize::from(packet_len));
        }
        let required = self.pending_transmit_len().saturating_add(additional);
        if required > self.limits.maximum_pending_transmit {
            return Err(TpktStreamError::TransmitQueueFull {
                maximum: self.limits.maximum_pending_transmit,
                required,
            });
        }
        // Admission finishes before changing either queue bytes or indices.
        if self.transmit_offset > 0 {
            self.transmit.drain_prefix(self.transmit_offset);
            self.transmit_offset = 0;
        }
        for payload in payloads {
            let packet_len = u16::try_from(payload.len() + HEADER_LEN)
                .map_err(|_| TpktStreamError::InvalidPayloadLength(payload.len()))?;
            self.transmit.extend_from_slice(&[VERSION, 0]);
            self.transmit.extend_from_slice(&packet_len.to_be_bytes());
            self.transmit.extend_from_slice(payload);
        }
        Ok(())
    }

    // COTP batch preflight/write over the same logical queue, without temporary packets.
    pub(crate) fn queue_data_tsdus<'a, E>(
        &mut self,
        tsdus: impl Iterator<Item = TsduParts<'a>> + Clone,
        maximum_data: usize,
    ) -> Result<(), TpktStreamError<E>> {
        self.check_data_transmit_lengths(
            tsdus.clone().map(TsduParts::len),
            maximum_data,
            self.pending_transmit_len(),
        )?;
        if self.transmit_offset > 0 {
            self.transmit.drain_prefix(self.transmit_offset);
            self.transmit_offset = 0;
        }
        for tsdu in tsdus {
            let count = tsdu.len().div_ceil(maximum_data).max(1);
            for index in 0..count {
                let start = index * maximum_data;
                let end = start.saturating_add(maximum_data).min(tsdu.len());
                self.append_data_frame(index + 1 == count, tsdu, start, end);
            }
        }
        Ok(())
    }

    pub(crate) fn check_data_transmit_lengths<E>(
        &self,
        lengths: impl Iterator<Item = usize>,
        maximum_data: usize,
        pending: usize,
    ) -> Result<(), TpktStreamError<E>> {
        if maximum_data == 0 {
            return Err(TpktStreamError::InvalidPayloadLength(3));
        }
        let mut additional = 0usize;
        for length in lengths {
            let largest_payload = length.min(maximum_data) + 3;
            if largest_payload + HEADER_LEN > self.limits.maximum_packet_len {
                return Err(TpktStreamError::InvalidPayloadLength(largest_payload));
            }
            let count = length.div_ceil(maximum_data).max(1);
            additional = count
                .checked_mul(7)
                .and_then(|overhead| overhead.checked_add(length))
                .and_then(|bytes| additional.checked_add(bytes))
                .ok_or(TpktStreamError::TransmitQueueFull {
                    maximum: self.limits.maximum_pending_transmit,
                    required: usize::MAX,
                })?;
        }
        let required =
            pending
                .checked_add(additional)
                .ok_or(TpktStreamError::TransmitQueueFull {
                    maximum: self.limits.maximum_pending_transmit,
                    required: usize::MAX,
                })?;
        if required > self.limits.maximum_pending_transmit {
            return Err(TpktStreamError::TransmitQueueFull {
                maximum: self.limits.maximum_pending_transmit,
                required,
            });
        }
        Ok(())
    }
    #[allow(
        clippy::cast_possible_truncation,
        reason = "queue preflight validates every 16-bit TPKT length before writes"
    )]
    fn append_data_frame(&mut self, end: bool, tsdu: TsduParts<'_>, start: usize, finish: usize) {
        let length = (finish - start + 7) as u16;
        self.transmit.extend_from_slice(&[VERSION, 0]);
        self.transmit.extend_from_slice(&length.to_be_bytes());
        self.transmit
            .extend_from_slice(&[2, 0xf0, if end { 0x80 } else { 0 }]);
        if start < tsdu.prefix_len {
            self.transmit
                .extend_from_slice(&tsdu.prefix[start..finish.min(tsdu.prefix_len)]);
        }
        if finish > tsdu.prefix_len {
            self.transmit.extend_from_slice(
                &tsdu.data[start.saturating_sub(tsdu.prefix_len)..finish - tsdu.prefix_len],
            );
        }
    }

    /// Performs at most one non-blocking transmission from the bounded queue.
    ///
    /// # Errors
    ///
    /// Returns stop, transport, or byte-stream contract failures.
    pub fn pump_transmit<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, TpktStreamError<S::Error>> {
        context.checkpoint().map_err(TpktStreamError::Stopped)?;
        if self.pending_transmit_len() == 0 {
            self.compact_transmit();
            return Ok(TpktTransmitStatus::Idle);
        }
        match stream.transmit(&self.transmit[self.transmit_offset..]) {
            Ok(TransmitStatus::Data(length)) => {
                if length == 0 || length > self.pending_transmit_len() {
                    return Err(TpktStreamError::TransportContractViolation);
                }
                self.transmit_offset += length;
                self.compact_transmit();
                context.checkpoint().map_err(TpktStreamError::Stopped)?;
                Ok(TpktTransmitStatus::Progress)
            }
            Ok(TransmitStatus::WouldBlock) => Ok(TpktTransmitStatus::WouldBlock),
            Err(error) => Err(TpktStreamError::Transport(error)),
        }
    }

    fn validate_header<E>(&self) -> Result<(), TpktStreamError<E>> {
        if let Some(&version) = self.receive.first()
            && version != VERSION
        {
            return Err(TpktStreamError::InvalidVersion(version));
        }
        if let Some(&reserved) = self.receive.get(1)
            && reserved != 0
        {
            return Err(TpktStreamError::NonZeroReserved(reserved));
        }
        if self.receive.len() >= HEADER_LEN {
            let length = self.declared_packet_len();
            if length < MIN_PACKET_LEN {
                return Err(TpktStreamError::InvalidPacketLength(length));
            }
            if length > self.limits.maximum_packet_len {
                return Err(TpktStreamError::PacketTooLarge {
                    maximum: self.limits.maximum_packet_len,
                    actual: length,
                });
            }
        }
        Ok(())
    }

    fn current_target_len<E>(&self) -> Result<usize, TpktStreamError<E>> {
        self.validate_header()?;
        Ok(if self.receive.len() < HEADER_LEN {
            HEADER_LEN
        } else {
            self.declared_packet_len()
        })
    }

    fn declared_packet_len(&self) -> usize {
        usize::from(u16::from_be_bytes([self.receive[2], self.receive[3]]))
    }

    fn compact_transmit(&mut self) {
        if self.transmit_offset == self.transmit.len() {
            self.transmit.clear();
            self.transmit_offset = 0;
        } else if self.transmit_offset > 0
            && self.transmit_offset >= self.transmit.len() - self.transmit_offset
        {
            self.transmit.drain_prefix(self.transmit_offset);
            self.transmit_offset = 0;
        }
    }
}

#[cfg(test)]
mod tests;
