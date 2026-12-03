//! OSI transport framing used by MMS over TCP.
//!
//! Standard baseline: ITU-T X.224 (11/1995) with Amendment 1 (08/1997); RFC 1006
//! (May 1987), updated by RFC 2126 (March 1997).
//! Verification: `OPEN-NORMATIVE`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

use core::error::Error;
use core::fmt;

mod cotp;
mod handshake;
mod session;
mod session_connection;
mod session_data;
mod session_handshake;
mod session_runner;
mod stream;

pub use cotp::{
    BorrowedCotpEvent, BorrowedCotpRunner, CotpBuffers, CotpPhase, CotpRole, CotpRunnerError,
    CotpRunnerState,
};
#[cfg(feature = "alloc")]
pub use cotp::{CotpEvent, CotpRunner};
pub use handshake::{
    EstablishedConnection, HandshakeError, HandshakeSliceError, HandshakeState, InitiatorHandshake,
    ResponderHandshake,
};
pub use session::{
    ParameterUnit, ParameterUnits, SessionDecodeError, SessionEncodeError, SessionSliceEncodeError,
    Spdu, SpduKind, decode_parameter_unit, decode_spdu, encode_parameter_unit_into,
    encode_spdu_into,
};
pub use session_connection::{
    SessionConnectionError, SessionConnectionOptions, SessionConnectionSliceError,
    SessionConnectionSpdu, decode_session_connection, encode_session_connection_into,
};
pub use session_data::{
    BorrowedSessionReassembler, Enclosure, SegmentedSsdu, SessionDataError, SessionDataSpdu,
    SessionReassemblerState, decode_session_data, encode_session_data_into,
};
pub use session_handshake::{
    EstablishedSession, InitiatorSession, ResponderSession, SessionHandshakeError,
    SessionHandshakeSliceError, SessionState,
};
pub use session_runner::{
    BorrowedSessionEvent, BorrowedSessionRunner, SessionBuffers, SessionPhase, SessionReleaseKind,
    SessionRole, SessionRunnerConfig, SessionRunnerError, SessionRunnerState,
};
#[cfg(feature = "alloc")]
pub use session_runner::{SessionEvent, SessionRunner};
#[cfg(feature = "alloc")]
pub use stream::TpktStream;
pub use stream::{
    BorrowedTpktStream, TpktReceiveStatus, TpktStreamError, TpktStreamLimitError, TpktStreamLimits,
    TpktStreamState, TpktTransmitStatus,
};

#[cfg(feature = "alloc")]
pub use session::{encode_parameter_unit, encode_spdu};
#[cfg(feature = "alloc")]
pub use session_connection::encode_session_connection;
#[cfg(feature = "alloc")]
pub use session_data::{SessionReassembler, encode_segmented_ssdu, encode_session_data};

const TPKT_VERSION: u8 = 3;
const TPKT_HEADER_LEN: usize = 4;
const TPKT_MIN_PACKET_LEN: usize = 7;
const COTP_DT_HEADER_LEN: usize = 3;
const COTP_DT_LENGTH_INDICATOR: u8 = 2;
const COTP_DT_CODE_MASK: u8 = 0xf0;
const COTP_DT_CODE: u8 = 0xf0;
const COTP_EOT_MASK: u8 = 0x80;
const COTP_TPDU_NUMBER_MASK: u8 = 0x7f;
const COTP_CONNECTION_FIXED_LEN: usize = 7;
const COTP_CR_CODE: u8 = 0xe0;
const COTP_CC_CODE: u8 = 0xd0;
const COTP_CALLING_TSAP: u8 = 0xc1;
const COTP_CALLED_TSAP: u8 = 0xc2;
const COTP_TPDU_SIZE: u8 = 0xc0;
const COTP_MAX_CONNECTION_TPDU_LEN: usize = 128;

/// A borrowed TPKT frame.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Tpkt<'a> {
    /// Bytes carried after the four-octet TPKT header.
    pub payload: &'a [u8],
}

impl core::fmt::Debug for Tpkt<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tpkt")
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// A borrowed COTP Data TPDU.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DataTpdu<'a> {
    /// Four-bit credit field received from the peer. Class 0 senders emit zero.
    pub credit: u8,
    /// Whether this TPDU ends the current transport service data unit.
    pub end_of_tsd: bool,
    /// Seven-bit TPDU sequence number.
    pub tpdu_number: u8,
    /// Transport user data following the COTP header.
    pub user_data: &'a [u8],
}

impl core::fmt::Debug for DataTpdu<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataTpdu")
            .field("credit", &self.credit)
            .field("end_of_tsd", &self.end_of_tsd)
            .field("tpdu_number", &self.tpdu_number)
            .field("user_data_len", &self.user_data.len())
            .finish_non_exhaustive()
    }
}

/// Connection TPDU type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionKind {
    /// Connection Request (CR).
    Request,
    /// Connection Confirm (CC).
    Confirm,
}

/// A borrowed COTP Connection Request or Connection Confirm TPDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionTpdu<'a> {
    /// Request or confirmation.
    pub kind: ConnectionKind,
    /// Credit nibble received with the TPDU code.
    pub credit: u8,
    /// Destination transport reference.
    pub destination_reference: u16,
    /// Source transport reference.
    pub source_reference: u16,
    /// Raw class-and-options octet. Class 0 is encoded as zero.
    pub class_options: u8,
    /// Structurally validated variable-part parameters.
    pub parameters: &'a [u8],
    /// Optional initial user data following the header.
    pub user_data: &'a [u8],
}

impl ConnectionTpdu<'_> {
    /// Returns the last value of a parameter, as required when parameters are duplicated.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::MalformedCotpParameter`] if the stored parameter area is malformed.
    pub fn parameter(&self, code: u8) -> Result<Option<&[u8]>, DecodeError> {
        find_parameter(self.parameters, code)
    }

    /// Returns the calling TSAP selector when present.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::MalformedCotpParameter`] for malformed parameters.
    pub fn calling_tsap(&self) -> Result<Option<&[u8]>, DecodeError> {
        self.parameter(COTP_CALLING_TSAP)
    }

    /// Returns the called or responding TSAP selector when present.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::MalformedCotpParameter`] for malformed parameters.
    pub fn called_tsap(&self) -> Result<Option<&[u8]>, DecodeError> {
        self.parameter(COTP_CALLED_TSAP)
    }
}

/// Values used to encode a class 0 Connection Request or Confirm TPDU.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Class0Connection<'a> {
    /// Destination transport reference. A request must use zero.
    pub destination_reference: u16,
    /// Non-zero local transport reference.
    pub source_reference: u16,
    /// Calling TSAP selector, normally present only in a request.
    pub calling_tsap: Option<&'a [u8]>,
    /// Called TSAP selector in a request or responding selector in a confirmation.
    pub called_tsap: Option<&'a [u8]>,
    /// Optional standard TPDU-size exponent from 7 (128) through 11 (2048) for class 0.
    pub tpdu_size_exponent: Option<u8>,
    /// Optional initial user data allowed by RFC 1006 for testing.
    pub user_data: &'a [u8],
}

/// Error produced while decoding TPKT or the supported COTP subset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// More bytes are required to decode the declared frame.
    UnexpectedEof {
        /// Minimum total bytes required.
        needed: usize,
        /// Bytes currently available.
        available: usize,
    },
    /// The TPKT version was not version 3.
    InvalidTpktVersion(u8),
    /// The reserved TPKT octet was non-zero.
    NonZeroReservedOctet(u8),
    /// The declared TPKT size was smaller than the minimum header plus TPDU.
    InvalidTpktLength(u16),
    /// The COTP header length is not valid for a Data TPDU.
    InvalidCotpHeaderLength(u8),
    /// The TPDU code is not the COTP Data code.
    UnsupportedTpduCode(u8),
    /// The connection header is shorter than its fixed part or exceeds the available bytes.
    InvalidConnectionHeaderLength(u8),
    /// The TPDU code is neither Connection Request nor Connection Confirm.
    UnsupportedConnectionTpduCode(u8),
    /// A parameter header or its declared value is truncated.
    MalformedCotpParameter,
    /// A Connection TPDU exceeds the 128-octet X.224 limit.
    ConnectionTpduTooLarge(usize),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { needed, available } => {
                write!(
                    formatter,
                    "truncated frame: need {needed} bytes, have {available}"
                )
            }
            Self::InvalidTpktVersion(version) => {
                write!(formatter, "unsupported TPKT version {version}")
            }
            Self::NonZeroReservedOctet(value) => {
                write!(formatter, "TPKT reserved octet is {value}, expected zero")
            }
            Self::InvalidTpktLength(length) => {
                write!(formatter, "invalid TPKT packet length {length}")
            }
            Self::InvalidCotpHeaderLength(length) => {
                write!(formatter, "invalid COTP Data TPDU header length {length}")
            }
            Self::UnsupportedTpduCode(code) => {
                write!(formatter, "unsupported COTP TPDU code 0x{code:02x}")
            }
            Self::InvalidConnectionHeaderLength(length) => {
                write!(formatter, "invalid COTP connection header length {length}")
            }
            Self::UnsupportedConnectionTpduCode(code) => {
                write!(
                    formatter,
                    "unsupported COTP connection TPDU code 0x{code:02x}"
                )
            }
            Self::MalformedCotpParameter => formatter.write_str("malformed COTP parameter"),
            Self::ConnectionTpduTooLarge(length) => {
                write!(
                    formatter,
                    "COTP connection TPDU length {length} exceeds 128 octets"
                )
            }
        }
    }
}

impl Error for DecodeError {}

/// Error produced while encoding a frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// A TPKT payload is too short to contain the smallest TPDU.
    PayloadTooShort(usize),
    /// TPKT uses a 16-bit total packet length and the payload exceeds it.
    PayloadTooLarge(usize),
    /// A Connection Request used a non-zero destination reference.
    InvalidRequestDestinationReference(u16),
    /// A source reference used a reserved value.
    InvalidSourceReference(u16),
    /// A TSAP selector cannot fit in the one-octet parameter length.
    TsapSelectorTooLong(usize),
    /// A class 0 standard TPDU-size exponent is outside 7 through 11.
    InvalidTpduSizeExponent(u8),
    /// A Connection TPDU exceeds the 128-octet X.224 limit.
    ConnectionTpduTooLarge(usize),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooShort(length) => {
                write!(
                    formatter,
                    "payload of {length} bytes is shorter than a TPDU header"
                )
            }
            Self::PayloadTooLarge(length) => {
                write!(
                    formatter,
                    "payload of {length} bytes exceeds the TPKT limit"
                )
            }
            Self::InvalidRequestDestinationReference(reference) => {
                write!(
                    formatter,
                    "Connection Request destination reference is {reference}, expected zero"
                )
            }
            Self::InvalidSourceReference(reference) => {
                write!(
                    formatter,
                    "reserved COTP source reference 0x{reference:04x}"
                )
            }
            Self::TsapSelectorTooLong(length) => {
                write!(
                    formatter,
                    "TSAP selector length {length} exceeds 255 octets"
                )
            }
            Self::InvalidTpduSizeExponent(value) => {
                write!(
                    formatter,
                    "TPDU-size exponent {value} is invalid for class 0"
                )
            }
            Self::ConnectionTpduTooLarge(length) => {
                write!(
                    formatter,
                    "COTP connection TPDU length {length} exceeds 128 octets"
                )
            }
        }
    }
}

impl Error for EncodeError {}

/// Decodes one TPKT frame and returns the bytes following it.
///
/// This function is suitable for a receive buffer that may contain multiple complete frames. A
/// truncated input is reported without consuming data.
///
/// # Errors
///
/// Returns [`DecodeError`] for a truncated header or payload, an invalid version or reserved octet,
/// or a declared size smaller than the TPKT header.
pub fn decode_tpkt(input: &[u8]) -> Result<(Tpkt<'_>, &[u8]), DecodeError> {
    if input.len() < TPKT_HEADER_LEN {
        return Err(DecodeError::UnexpectedEof {
            needed: TPKT_HEADER_LEN,
            available: input.len(),
        });
    }
    if input[0] != TPKT_VERSION {
        return Err(DecodeError::InvalidTpktVersion(input[0]));
    }
    if input[1] != 0 {
        return Err(DecodeError::NonZeroReservedOctet(input[1]));
    }

    let packet_len = u16::from_be_bytes([input[2], input[3]]);
    if usize::from(packet_len) < TPKT_MIN_PACKET_LEN {
        return Err(DecodeError::InvalidTpktLength(packet_len));
    }
    let packet_len = usize::from(packet_len);
    if input.len() < packet_len {
        return Err(DecodeError::UnexpectedEof {
            needed: packet_len,
            available: input.len(),
        });
    }

    Ok((
        Tpkt {
            payload: &input[TPKT_HEADER_LEN..packet_len],
        },
        &input[packet_len..],
    ))
}

/// Appends one TPKT frame to `output`.
///
/// # Errors
///
/// Returns [`EncodeError::PayloadTooLarge`] when the header and payload cannot fit in the TPKT
/// 16-bit packet length.
#[cfg(feature = "alloc")]
pub fn encode_tpkt(payload: &[u8], output: &mut Vec<u8>) -> Result<(), EncodeError> {
    if payload.len() < TPKT_MIN_PACKET_LEN - TPKT_HEADER_LEN {
        return Err(EncodeError::PayloadTooShort(payload.len()));
    }
    let packet_len = packet_length(payload.len(), TPKT_HEADER_LEN)?;

    output.extend_from_slice(&[TPKT_VERSION, 0]);
    output.extend_from_slice(&packet_len.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(())
}

/// Caller-buffer encoding failure. Every failure leaves the output untouched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SliceEncodeError {
    /// Invalid input, retaining the existing frame encoder's error category.
    Invalid(EncodeError),
    /// Exact capacity required for retry.
    BufferTooSmall {
        /// Complete frame length, including all headers.
        required: usize,
    },
}
impl fmt::Display for SliceEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(formatter),
            Self::BufferTooSmall { required } => {
                write!(formatter, "OSI output requires {required} bytes")
            }
        }
    }
}
impl Error for SliceEncodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::BufferTooSmall { .. } => None,
        }
    }
}
impl From<EncodeError> for SliceEncodeError {
    fn from(error: EncodeError) -> Self {
        Self::Invalid(error)
    }
}
fn packet_length(payload_length: usize, header_length: usize) -> Result<u16, EncodeError> {
    payload_length
        .checked_add(header_length)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(EncodeError::PayloadTooLarge(payload_length))
}
fn require_capacity(output: &[u8], length: u16) -> Result<usize, SliceEncodeError> {
    let required = usize::from(length);
    if output.len() < required {
        Err(SliceEncodeError::BufferTooSmall { required })
    } else {
        Ok(required)
    }
}
/// Encode one TPKT frame into caller storage without allocation. Return bytes written
/// and preserve trailing capacity. Validate input and full capacity before any mutation.
/// # Errors
/// Invalid payload length or short buffer; the entire output remains unchanged.
pub fn encode_tpkt_into(payload: &[u8], output: &mut [u8]) -> Result<usize, SliceEncodeError> {
    if payload.len() < TPKT_MIN_PACKET_LEN - TPKT_HEADER_LEN {
        return Err(EncodeError::PayloadTooShort(payload.len()).into());
    }
    let length = packet_length(payload.len(), TPKT_HEADER_LEN)?;
    let required = require_capacity(output, length)?;
    output[..2].copy_from_slice(&[TPKT_VERSION, 0]);
    output[2..4].copy_from_slice(&length.to_be_bytes());
    output[4..required].copy_from_slice(payload);
    Ok(required)
}
/// Encode a class-0 COTP Data TPDU inside TPKT without allocation. Return bytes written
/// and preserve trailing capacity. Empty user data is a valid seven-octet packet.
/// # Errors
/// Invalid total packet length or short buffer; the entire output remains unchanged.
pub fn encode_data_packet_into(
    end_of_tsd: bool,
    user_data: &[u8],
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    let length = packet_length(user_data.len(), COTP_DT_HEADER_LEN + TPKT_HEADER_LEN)?;
    let required = require_capacity(output, length)?;
    output[..2].copy_from_slice(&[TPKT_VERSION, 0]);
    output[2..4].copy_from_slice(&length.to_be_bytes());
    output[4..7].copy_from_slice(&[
        COTP_DT_LENGTH_INDICATOR,
        COTP_DT_CODE,
        if end_of_tsd { COTP_EOT_MASK } else { 0 },
    ]);
    output[7..required].copy_from_slice(user_data);
    Ok(required)
}

/// Decodes a strict COTP Data TPDU.
///
/// # Errors
///
/// Returns [`DecodeError`] for a truncated header, a header length other than two, or a TPDU code
/// other than Data (`0xf0`).
pub fn decode_data_tpdu(input: &[u8]) -> Result<DataTpdu<'_>, DecodeError> {
    if input.len() < COTP_DT_HEADER_LEN {
        return Err(DecodeError::UnexpectedEof {
            needed: COTP_DT_HEADER_LEN,
            available: input.len(),
        });
    }
    if input[0] != COTP_DT_LENGTH_INDICATOR {
        return Err(DecodeError::InvalidCotpHeaderLength(input[0]));
    }
    if input[1] & COTP_DT_CODE_MASK != COTP_DT_CODE {
        return Err(DecodeError::UnsupportedTpduCode(input[1]));
    }

    Ok(DataTpdu {
        credit: input[1] & 0x0f,
        end_of_tsd: input[2] & COTP_EOT_MASK != 0,
        tpdu_number: input[2] & COTP_TPDU_NUMBER_MASK,
        user_data: &input[COTP_DT_HEADER_LEN..],
    })
}

fn validate_parameters(mut parameters: &[u8]) -> Result<(), DecodeError> {
    while !parameters.is_empty() {
        if parameters.len() < 2 {
            return Err(DecodeError::MalformedCotpParameter);
        }
        let value_len = usize::from(parameters[1]);
        let parameter_len = value_len
            .checked_add(2)
            .ok_or(DecodeError::MalformedCotpParameter)?;
        if parameters.len() < parameter_len {
            return Err(DecodeError::MalformedCotpParameter);
        }
        parameters = &parameters[parameter_len..];
    }
    Ok(())
}

fn find_parameter(mut parameters: &[u8], wanted: u8) -> Result<Option<&[u8]>, DecodeError> {
    let mut found = None;
    while !parameters.is_empty() {
        if parameters.len() < 2 {
            return Err(DecodeError::MalformedCotpParameter);
        }
        let value_len = usize::from(parameters[1]);
        let parameter_len = value_len
            .checked_add(2)
            .ok_or(DecodeError::MalformedCotpParameter)?;
        if parameters.len() < parameter_len {
            return Err(DecodeError::MalformedCotpParameter);
        }
        if parameters[0] == wanted {
            found = Some(&parameters[2..parameter_len]);
        }
        parameters = &parameters[parameter_len..];
    }
    Ok(found)
}

/// Decodes a COTP Connection Request or Connection Confirm TPDU.
///
/// Parameter TLVs are structurally validated. Unknown parameters remain available in the raw
/// parameter area; their class-specific semantics will be enforced by the connection state machine.
///
/// # Errors
///
/// Returns [`DecodeError`] for truncated or oversized TPDUs, invalid header lengths, unsupported
/// TPDU codes, or malformed parameters.
pub fn decode_connection_tpdu(input: &[u8]) -> Result<ConnectionTpdu<'_>, DecodeError> {
    if input.len() > COTP_MAX_CONNECTION_TPDU_LEN {
        return Err(DecodeError::ConnectionTpduTooLarge(input.len()));
    }
    if input.len() < COTP_CONNECTION_FIXED_LEN {
        return Err(DecodeError::UnexpectedEof {
            needed: COTP_CONNECTION_FIXED_LEN,
            available: input.len(),
        });
    }

    let header_len = usize::from(input[0]) + 1;
    if header_len < COTP_CONNECTION_FIXED_LEN {
        return Err(DecodeError::InvalidConnectionHeaderLength(input[0]));
    }
    if input.len() < header_len {
        return Err(DecodeError::UnexpectedEof {
            needed: header_len,
            available: input.len(),
        });
    }

    let kind = match input[1] & 0xf0 {
        COTP_CR_CODE => ConnectionKind::Request,
        COTP_CC_CODE => ConnectionKind::Confirm,
        _ => return Err(DecodeError::UnsupportedConnectionTpduCode(input[1])),
    };
    let parameters = &input[COTP_CONNECTION_FIXED_LEN..header_len];
    validate_parameters(parameters)?;

    Ok(ConnectionTpdu {
        kind,
        credit: input[1] & 0x0f,
        destination_reference: u16::from_be_bytes([input[2], input[3]]),
        source_reference: u16::from_be_bytes([input[4], input[5]]),
        class_options: input[6],
        parameters,
        user_data: &input[header_len..],
    })
}

fn connection_tpdu_length(
    kind: ConnectionKind,
    connection: Class0Connection<'_>,
) -> Result<usize, EncodeError> {
    if kind == ConnectionKind::Request && connection.destination_reference != 0 {
        return Err(EncodeError::InvalidRequestDestinationReference(
            connection.destination_reference,
        ));
    }
    if connection.source_reference == 0 || connection.source_reference == u16::MAX {
        return Err(EncodeError::InvalidSourceReference(
            connection.source_reference,
        ));
    }
    if connection
        .tpdu_size_exponent
        .is_some_and(|exponent| !(7..=11).contains(&exponent))
    {
        return Err(EncodeError::InvalidTpduSizeExponent(
            connection.tpdu_size_exponent.unwrap_or(0),
        ));
    }
    let mut header_len = COTP_CONNECTION_FIXED_LEN;
    for selector in [connection.calling_tsap, connection.called_tsap]
        .into_iter()
        .flatten()
    {
        if selector.len() > usize::from(u8::MAX) {
            return Err(EncodeError::TsapSelectorTooLong(selector.len()));
        }
        header_len += 2 + selector.len();
    }
    if connection.tpdu_size_exponent.is_some() {
        header_len += 3;
    }
    if header_len - 1 > usize::from(u8::MAX) {
        return Err(EncodeError::ConnectionTpduTooLarge(header_len));
    }
    let length = header_len.saturating_add(connection.user_data.len());
    if length > COTP_MAX_CONNECTION_TPDU_LEN {
        return Err(EncodeError::ConnectionTpduTooLarge(length));
    }
    Ok(length)
}
#[allow(
    clippy::cast_possible_truncation,
    reason = "connection_tpdu_length preflights all widths and the 128-byte connection bound before any writes"
)]
fn write_connection_tpdu(
    kind: ConnectionKind,
    connection: Class0Connection<'_>,
    output: &mut [u8],
) {
    let code = match kind {
        ConnectionKind::Request => COTP_CR_CODE,
        ConnectionKind::Confirm => COTP_CC_CODE,
    };
    output[1] = code;
    output[2..4].copy_from_slice(&connection.destination_reference.to_be_bytes());
    output[4..6].copy_from_slice(&connection.source_reference.to_be_bytes());
    output[6] = 0;
    let mut offset = COTP_CONNECTION_FIXED_LEN;
    for (code, selector) in [
        (COTP_CALLING_TSAP, connection.calling_tsap),
        (COTP_CALLED_TSAP, connection.called_tsap),
    ] {
        if let Some(selector) = selector {
            output[offset] = code;
            output[offset + 1] = selector.len() as u8;
            offset += 2;
            output[offset..offset + selector.len()].copy_from_slice(selector);
            offset += selector.len();
        }
    }
    if let Some(exponent) = connection.tpdu_size_exponent {
        output[offset..offset + 3].copy_from_slice(&[COTP_TPDU_SIZE, 1, exponent]);
        offset += 3;
    }
    output[0] = (offset - 1) as u8;
    output[offset..offset + connection.user_data.len()].copy_from_slice(connection.user_data);
}
/// Encode one class-0 Connection Request/Confirm TPDU into caller storage.
/// # Errors
/// Existing reference/selector/size validation or exact capacity failure; all output
/// remains unchanged on error and trailing capacity is preserved on success.
pub fn encode_connection_tpdu_into(
    kind: ConnectionKind,
    connection: Class0Connection<'_>,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    let length = connection_tpdu_length(kind, connection)?;
    if output.len() < length {
        return Err(SliceEncodeError::BufferTooSmall { required: length });
    }
    write_connection_tpdu(kind, connection, &mut output[..length]);
    Ok(length)
}
/// Encode a TPKT-framed class-0 Connection Request/Confirm into caller storage.
/// # Errors
/// Invalid connection or exact complete-packet capacity; error preserves all output.
pub fn encode_connection_packet_into(
    kind: ConnectionKind,
    connection: Class0Connection<'_>,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    let length = connection_tpdu_length(kind, connection)? + TPKT_HEADER_LEN;
    if output.len() < length {
        return Err(SliceEncodeError::BufferTooSmall { required: length });
    }
    let packet_length =
        u16::try_from(length).map_err(|_| EncodeError::ConnectionTpduTooLarge(length))?;
    output[..2].copy_from_slice(&[TPKT_VERSION, 0]);
    output[2..4].copy_from_slice(&packet_length.to_be_bytes());
    write_connection_tpdu(kind, connection, &mut output[TPKT_HEADER_LEN..length]);
    Ok(length)
}
/// Appends a class-0 Connection Request or Confirm TPDU using the shared slice encoder.
/// # Errors
/// Reserved references, oversized selectors/TPDUs or unsupported size exponents.
#[cfg(feature = "alloc")]
pub fn encode_connection_tpdu(
    kind: ConnectionKind,
    connection: Class0Connection<'_>,
    output: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let length = connection_tpdu_length(kind, connection)?;
    let mut buffer = [0; COTP_MAX_CONNECTION_TPDU_LEN];
    write_connection_tpdu(kind, connection, &mut buffer[..length]);
    output.extend_from_slice(&buffer[..length]);
    Ok(())
}

/// Appends a strict COTP Data TPDU to `output`.
#[cfg(feature = "alloc")]
pub fn encode_data_tpdu(end_of_tsd: bool, user_data: &[u8], output: &mut Vec<u8>) {
    let eot = if end_of_tsd { COTP_EOT_MASK } else { 0 };
    output.extend_from_slice(&[COTP_DT_LENGTH_INDICATOR, COTP_DT_CODE, eot]);
    output.extend_from_slice(user_data);
}

/// Decodes one TPKT frame containing a COTP Data TPDU.
///
/// # Errors
///
/// Returns errors from [`decode_tpkt`] or [`decode_data_tpdu`].
pub fn decode_data_packet(input: &[u8]) -> Result<(DataTpdu<'_>, &[u8]), DecodeError> {
    let (tpkt, remainder) = decode_tpkt(input)?;
    let data = decode_data_tpdu(tpkt.payload)?;
    Ok((data, remainder))
}

/// Appends a TPKT frame containing one COTP Data TPDU.
///
/// # Errors
///
/// Returns [`EncodeError`] when the total packet length is invalid.
#[cfg(feature = "alloc")]
pub fn encode_data_packet(
    end_of_tsd: bool,
    user_data: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let packet_len = packet_length(user_data.len(), COTP_DT_HEADER_LEN + TPKT_HEADER_LEN)?;
    let eot = if end_of_tsd { COTP_EOT_MASK } else { 0 };

    output.extend_from_slice(&[TPKT_VERSION, 0]);
    output.extend_from_slice(&packet_len.to_be_bytes());
    output.extend_from_slice(&[COTP_DT_LENGTH_INDICATOR, COTP_DT_CODE, eot]);
    output.extend_from_slice(user_data);
    Ok(())
}

/// Decodes one TPKT frame containing a COTP Connection Request or Confirm TPDU.
///
/// # Errors
///
/// Returns errors from [`decode_tpkt`] or [`decode_connection_tpdu`].
pub fn decode_connection_packet(input: &[u8]) -> Result<(ConnectionTpdu<'_>, &[u8]), DecodeError> {
    let (tpkt, remainder) = decode_tpkt(input)?;
    let connection = decode_connection_tpdu(tpkt.payload)?;
    Ok((connection, remainder))
}

/// Appends a TPKT frame containing a class 0 Connection Request or Confirm TPDU.
///
/// # Errors
///
/// Returns errors from [`encode_connection_tpdu`] or [`encode_tpkt`].
#[cfg(feature = "alloc")]
pub fn encode_connection_packet(
    kind: ConnectionKind,
    connection: Class0Connection<'_>,
    output: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let length = connection_tpdu_length(kind, connection)? + TPKT_HEADER_LEN;
    let mut buffer = [0; COTP_MAX_CONNECTION_TPDU_LEN + TPKT_HEADER_LEN];
    let packet_length =
        u16::try_from(length).map_err(|_| EncodeError::ConnectionTpduTooLarge(length))?;
    buffer[..2].copy_from_slice(&[TPKT_VERSION, 0]);
    buffer[2..4].copy_from_slice(&packet_length.to_be_bytes());
    write_connection_tpdu(kind, connection, &mut buffer[TPKT_HEADER_LEN..length]);
    output.extend_from_slice(&buffer[..length]);
    Ok(())
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn decodes_tpkt_and_preserves_next_frame() {
        let input = [3, 0, 0, 7, 0xaa, 0xbb, 0xcc, 0xdd];
        let (frame, remainder) = decode_tpkt(&input).expect("valid TPKT frame");
        assert_eq!(frame.payload, [0xaa, 0xbb, 0xcc]);
        assert_eq!(remainder, [0xdd]);
    }

    #[test]
    fn reports_declared_tpkt_size_for_streaming() {
        assert_eq!(
            decode_tpkt(&[3, 0, 0, 8, 0xaa]),
            Err(DecodeError::UnexpectedEof {
                needed: 8,
                available: 5,
            })
        );
    }

    #[test]
    fn rejects_invalid_tpkt_header() {
        assert_eq!(
            decode_tpkt(&[2, 0, 0, 4]),
            Err(DecodeError::InvalidTpktVersion(2))
        );
        assert_eq!(
            decode_tpkt(&[3, 1, 0, 4]),
            Err(DecodeError::NonZeroReservedOctet(1))
        );
        assert_eq!(
            decode_tpkt(&[3, 0, 0, 3]),
            Err(DecodeError::InvalidTpktLength(3))
        );
        assert_eq!(
            decode_tpkt(&[3, 0, 0, 4]),
            Err(DecodeError::InvalidTpktLength(4))
        );
        assert_eq!(
            encode_tpkt(&[], &mut Vec::new()),
            Err(EncodeError::PayloadTooShort(0))
        );
    }

    #[test]
    fn round_trips_cotp_data_packet() {
        let mut encoded = Vec::new();
        encode_data_packet(true, &[0x61, 0x01, 0x00], &mut encoded)
            .expect("small data packet must encode");

        assert_eq!(encoded, [3, 0, 0, 10, 2, 0xf0, 0x80, 0x61, 0x01, 0]);
        let (decoded, remainder) = decode_data_packet(&encoded).expect("packet must decode");
        assert!(decoded.end_of_tsd);
        assert_eq!(decoded.credit, 0);
        assert_eq!(decoded.tpdu_number, 0);
        assert_eq!(decoded.user_data, [0x61, 0x01, 0]);
        assert_eq!(remainder, []);
    }

    #[test]
    fn supports_segmented_data_tpdu_flags() {
        let decoded = decode_data_tpdu(&[2, 0xf0, 0x2a, 0xde, 0xad]).expect("valid Data TPDU");
        assert!(!decoded.end_of_tsd);
        assert_eq!(decoded.tpdu_number, 42);
        assert_eq!(decoded.user_data, [0xde, 0xad]);
    }

    #[test]
    fn rejects_invalid_cotp_data_header() {
        assert_eq!(
            decode_data_tpdu(&[3, 0xf0, 0x80, 0]),
            Err(DecodeError::InvalidCotpHeaderLength(3))
        );
        assert_eq!(
            decode_data_tpdu(&[2, 0xe0, 0x80]),
            Err(DecodeError::UnsupportedTpduCode(0xe0))
        );
    }

    #[test]
    fn rejects_oversized_tpkt_without_partial_output() {
        let payload = vec![0; usize::from(u16::MAX)];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_tpkt(&payload, &mut output),
            Err(EncodeError::PayloadTooLarge(payload.len()))
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn rejects_oversized_data_packet_without_partial_output() {
        let user_data = vec![0; usize::from(u16::MAX)];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_data_packet(true, &user_data, &mut output),
            Err(EncodeError::PayloadTooLarge(user_data.len()))
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_class_zero_connection_request() {
        let connection = Class0Connection {
            destination_reference: 0,
            source_reference: 1,
            calling_tsap: Some(&[1, 0]),
            called_tsap: Some(&[1, 2]),
            tpdu_size_exponent: Some(10),
            user_data: &[],
        };
        let mut encoded = Vec::new();
        encode_connection_packet(ConnectionKind::Request, connection, &mut encoded)
            .expect("valid CR TPDU");

        assert_eq!(
            encoded,
            [
                3, 0, 0, 22, 17, 0xe0, 0, 0, 0, 1, 0, 0xc1, 2, 1, 0, 0xc2, 2, 1, 2, 0xc0, 1, 10,
            ]
        );
        let (decoded, remainder) =
            decode_connection_packet(&encoded).expect("encoded CR must decode");
        assert_eq!(decoded.kind, ConnectionKind::Request);
        assert_eq!(decoded.destination_reference, 0);
        assert_eq!(decoded.source_reference, 1);
        assert_eq!(decoded.class_options, 0);
        assert_eq!(
            decoded.calling_tsap().expect("valid parameters"),
            Some(&[1, 0][..])
        );
        assert_eq!(
            decoded.called_tsap().expect("valid parameters"),
            Some(&[1, 2][..])
        );
        assert_eq!(
            decoded.parameter(COTP_TPDU_SIZE).expect("valid parameters"),
            Some(&[10][..])
        );
        assert_eq!(remainder, []);
    }

    #[test]
    fn decodes_last_duplicate_connection_parameter() {
        let tpdu = [12, 0xe0, 0, 0, 0, 1, 0, 0xc1, 1, 0xaa, 0xc1, 1, 0xbb];
        let decoded = decode_connection_tpdu(&tpdu).expect("valid CR TPDU");
        assert_eq!(
            decoded.calling_tsap().expect("valid parameters"),
            Some(&[0xbb][..])
        );
    }

    #[test]
    fn round_trips_class_zero_connection_confirm() {
        let connection = Class0Connection {
            destination_reference: 1,
            source_reference: 2,
            called_tsap: Some(&[1, 0]),
            ..Class0Connection::default()
        };
        let mut encoded = Vec::new();
        encode_connection_packet(ConnectionKind::Confirm, connection, &mut encoded)
            .expect("valid CC TPDU");

        assert_eq!(
            encoded,
            [3, 0, 0, 15, 10, 0xd0, 0, 1, 0, 2, 0, 0xc2, 2, 1, 0]
        );
        let (decoded, remainder) =
            decode_connection_packet(&encoded).expect("encoded CC must decode");
        assert_eq!(decoded.kind, ConnectionKind::Confirm);
        assert_eq!(decoded.destination_reference, 1);
        assert_eq!(decoded.source_reference, 2);
        assert_eq!(
            decoded.called_tsap().expect("valid parameters"),
            Some(&[1, 0][..])
        );
        assert_eq!(remainder, []);
    }

    #[test]
    fn rejects_malformed_or_invalid_connection_tpdu() {
        assert_eq!(
            decode_connection_tpdu(&[8, 0xe0, 0, 0, 0, 1, 0, 0xc1, 2]),
            Err(DecodeError::MalformedCotpParameter)
        );
        let invalid_request = Class0Connection {
            destination_reference: 1,
            source_reference: 2,
            ..Class0Connection::default()
        };
        assert_eq!(
            encode_connection_tpdu(ConnectionKind::Request, invalid_request, &mut Vec::new()),
            Err(EncodeError::InvalidRequestDestinationReference(1))
        );
    }

    #[test]
    fn rejects_oversized_connection_without_partial_output() {
        let user_data = [0; 122];
        let connection = Class0Connection {
            source_reference: 1,
            user_data: &user_data,
            ..Class0Connection::default()
        };
        let mut output = vec![0xaa];
        assert_eq!(
            encode_connection_tpdu(ConnectionKind::Request, connection, &mut output),
            Err(EncodeError::ConnectionTpduTooLarge(129))
        );
        assert_eq!(output, [0xaa]);
    }
}

#[cfg(test)]
mod core_tests {
    use super::*;
    #[test]
    fn caller_buffers_preserve_output_on_retry_and_invalid_lengths() {
        let mut bytes = [0xa5; 11];
        assert_eq!(
            encode_data_packet_into(true, &[1, 2, 3], &mut bytes[..9]),
            Err(SliceEncodeError::BufferTooSmall { required: 10 })
        );
        assert_eq!(bytes, [0xa5; 11]);
        assert_eq!(
            encode_tpkt_into(&[1, 2], &mut bytes),
            Err(SliceEncodeError::Invalid(EncodeError::PayloadTooShort(2)))
        );
        assert_eq!(bytes, [0xa5; 11]);
        assert_eq!(
            encode_data_packet_into(true, &[1, 2, 3], &mut bytes),
            Ok(10)
        );
        assert_eq!(&bytes[..10], &[3, 0, 0, 10, 2, 0xf0, 0x80, 1, 2, 3]);
        assert_eq!(bytes[10], 0xa5);
        let (data, rest) = decode_data_packet(&bytes).unwrap();
        assert!(data.end_of_tsd);
        assert_eq!(data.user_data, [1, 2, 3]);
        assert_eq!(rest, [0xa5]);
        let mut short = [0xa5; 6];
        assert_eq!(
            encode_tpkt_into(&[2, 0xf0, 0], &mut short),
            Err(SliceEncodeError::BufferTooSmall { required: 7 })
        );
        assert_eq!(short, [0xa5; 6]);
        assert_eq!(
            packet_length(usize::MAX, 7),
            Err(EncodeError::PayloadTooLarge(usize::MAX))
        );
    }
    #[test]
    fn caller_data_vectors_match_owned_encoders_and_maximum_frame_boundary() {
        let value = [0x5a; 512];
        for length in [0, 1, 127, 128, 255, 256, 512] {
            for end in [false, true] {
                let mut output = [0xa5; 520];
                let size = encode_data_packet_into(end, &value[..length], &mut output).unwrap();
                let (data, tail) = decode_data_packet(&output[..size]).unwrap();
                assert_eq!(data.user_data, &value[..length]);
                assert_eq!(data.end_of_tsd, end);
                assert_eq!(tail, []);
                assert_eq!(output[size], 0xa5);
                #[cfg(feature = "alloc")]
                {
                    let mut owned = Vec::new();
                    encode_data_packet(end, &value[..length], &mut owned).unwrap();
                    assert_eq!(owned, output[..size]);
                    let mut tpkt = [0; 520];
                    let tpkt_size = encode_tpkt_into(&owned[4..], &mut tpkt).unwrap();
                    let mut owned_tpkt = Vec::new();
                    encode_tpkt(&owned[4..], &mut owned_tpkt).unwrap();
                    assert_eq!(owned_tpkt, tpkt[..tpkt_size]);
                }
            }
        }
        let maximum = std::vec![0x5a; 65529];
        let mut output = std::vec![0xa5; 65536];
        assert_eq!(
            encode_data_packet_into(true, &maximum[..65528], &mut output),
            Ok(65535)
        );
        let (data, tail) = decode_data_packet(&output).unwrap();
        assert_eq!(data.user_data, &maximum[..65528]);
        assert_eq!(tail, [0xa5]);
        let mut untouched = [0xa5; 8];
        assert_eq!(
            encode_data_packet_into(true, &maximum, &mut untouched),
            Err(SliceEncodeError::Invalid(EncodeError::PayloadTooLarge(
                65529
            )))
        );
        assert_eq!(untouched, [0xa5; 8]);
    }
    #[test]
    fn core_borrowed_transport_and_session_decoders_retain_strict_validation() {
        let spdu = decode_spdu(&[1, 3, 25, 1, 1, 0xaa, 0xbb]).unwrap();
        let data = decode_session_data(&spdu).unwrap();
        assert_eq!(
            data.enclosure,
            Some(Enclosure {
                beginning: true,
                end: false
            })
        );
        assert_eq!(data.user_information, [0xaa, 0xbb]);
        let connect = decode_spdu(&[13, 0]).unwrap();
        assert_eq!(decode_session_connection(&connect).unwrap().version, 1);
        assert!(decode_spdu(&[13, 3, 0xaa]).is_err());
        assert!(decode_data_packet(&[3, 0, 0, 7, 2, 0xe0, 0]).is_err());
        assert!(decode_connection_packet(&[3, 0, 0, 7, 2, 0xf0, 0]).is_err());
        assert!(decode_tpkt(&[3, 1, 0, 7, 2, 0xf0, 0]).is_err());
    }
}
