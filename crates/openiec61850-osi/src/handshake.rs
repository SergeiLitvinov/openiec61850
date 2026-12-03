//! Transport class 0 connection-establishment state machines.
//!
//! Standard baseline: ITU-T X.224 (11/1995) with Amendment 1 (08/1997); RFC 1006
//! (May 1987), updated by RFC 2126 (March 1997).
//! Verification: `OPEN-NORMATIVE`.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::{
    Class0Connection, ConnectionKind, ConnectionTpdu, DecodeError, EncodeError, SliceEncodeError,
    encode_connection_packet_into,
};

#[cfg(feature = "alloc")]
use crate::encode_connection_packet;

const TPDU_SIZE_PARAMETER: u8 = 0xc0;
const RFC1006_DEFAULT_TPDU_SIZE: u16 = 65_531;

/// Observable phase of a class 0 connection handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeState {
    /// No request has been sent or accepted.
    Idle,
    /// The initiator has emitted a request and expects a confirmation.
    AwaitingConfirm,
    /// Both transport references and the maximum TPDU size are established.
    Established,
}

/// Negotiated class 0 connection properties.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstablishedConnection {
    /// Transport reference allocated by this endpoint.
    pub local_reference: u16,
    /// Transport reference allocated by the peer.
    pub remote_reference: u16,
    /// Negotiated maximum TPDU size in octets.
    pub maximum_tpdu_size: u16,
}

/// Connection-handshake validation or encoding error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeError {
    /// A method was called in a phase where it is not valid.
    UnexpectedState {
        /// Current phase.
        actual: HandshakeState,
        /// Required phase.
        expected: HandshakeState,
    },
    /// A request was received where a confirmation was required, or conversely.
    UnexpectedTpduKind(ConnectionKind),
    /// The peer proposed a transport class other than class 0.
    UnsupportedTransportClass(u8),
    /// A source or destination reference does not match the handshake.
    InvalidTransportReference(u16),
    /// The TPDU-size parameter is malformed or invalid for class 0.
    InvalidTpduSizeParameter,
    /// The confirmation increased the size offered by the initiator.
    IncreasedTpduSize {
        /// Size exponent offered in the request.
        offered: u8,
        /// Size exponent returned in the confirmation.
        confirmed: u8,
    },
    /// Underlying parameter decoding failed.
    Decode(DecodeError),
    /// Underlying packet encoding failed.
    Encode(EncodeError),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedState { actual, expected } => {
                write!(
                    formatter,
                    "handshake state is {actual:?}, expected {expected:?}"
                )
            }
            Self::UnexpectedTpduKind(kind) => {
                write!(formatter, "unexpected connection TPDU kind {kind:?}")
            }
            Self::UnsupportedTransportClass(class) => {
                write!(formatter, "unsupported transport class {class}")
            }
            Self::InvalidTransportReference(reference) => {
                write!(formatter, "invalid transport reference 0x{reference:04x}")
            }
            Self::InvalidTpduSizeParameter => {
                formatter.write_str("invalid class 0 TPDU-size parameter")
            }
            Self::IncreasedTpduSize { offered, confirmed } => write!(
                formatter,
                "confirmation TPDU-size exponent {confirmed} exceeds offered exponent {offered}"
            ),
            Self::Decode(error) => write!(formatter, "connection parameter error: {error}"),
            Self::Encode(error) => write!(formatter, "connection encoding error: {error}"),
        }
    }
}

impl Error for HandshakeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecodeError> for HandshakeError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<EncodeError> for HandshakeError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

/// Caller-buffer handshake failure; protocol errors retain the existing error type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeSliceError {
    /// Protocol/state/encoding validation failed.
    Invalid(HandshakeError),
    /// Complete encoded packet requires this exact buffer length.
    BufferTooSmall {
        /// Required complete packet octets.
        required: usize,
    },
}
impl fmt::Display for HandshakeSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::BufferTooSmall { required } => {
                write!(f, "COTP handshake buffer requires {required} bytes")
            }
        }
    }
}
impl Error for HandshakeSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::BufferTooSmall { .. } => None,
        }
    }
}
impl From<HandshakeError> for HandshakeSliceError {
    fn from(error: HandshakeError) -> Self {
        Self::Invalid(error)
    }
}
impl From<SliceEncodeError> for HandshakeSliceError {
    fn from(error: SliceEncodeError) -> Self {
        match error {
            SliceEncodeError::Invalid(error) => Self::Invalid(HandshakeError::Encode(error)),
            SliceEncodeError::BufferTooSmall { required } => Self::BufferTooSmall { required },
        }
    }
}

fn validate_local_reference(reference: u16) -> Result<(), HandshakeError> {
    if reference == 0 || reference == u16::MAX {
        Err(HandshakeError::InvalidTransportReference(reference))
    } else {
        Ok(())
    }
}

fn validate_class_zero(tpdu: &ConnectionTpdu<'_>) -> Result<(), HandshakeError> {
    let transport_class = tpdu.class_options >> 4;
    if transport_class == 0 {
        Ok(())
    } else {
        Err(HandshakeError::UnsupportedTransportClass(transport_class))
    }
}

fn tpdu_size_exponent(tpdu: &ConnectionTpdu<'_>) -> Result<Option<u8>, HandshakeError> {
    match tpdu.parameter(TPDU_SIZE_PARAMETER)? {
        None => Ok(None),
        Some([exponent @ 7..=11]) => Ok(Some(*exponent)),
        Some(_) => Err(HandshakeError::InvalidTpduSizeParameter),
    }
}

const fn size_from_exponent(exponent: Option<u8>) -> u16 {
    match exponent {
        Some(value) => 1_u16 << value,
        None => RFC1006_DEFAULT_TPDU_SIZE,
    }
}

/// Initiating side of a class 0 handshake.
#[derive(Clone, Copy, Debug)]
pub struct InitiatorHandshake {
    state: HandshakeState,
    local_reference: u16,
    offered_size_exponent: Option<u8>,
    established: Option<EstablishedConnection>,
}

impl InitiatorHandshake {
    /// Creates an idle initiator with a locally allocated transport reference.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidTransportReference`] for zero or `0xffff`.
    pub fn new(local_reference: u16) -> Result<Self, HandshakeError> {
        validate_local_reference(local_reference)?;
        Ok(Self {
            state: HandshakeState::Idle,
            local_reference,
            offered_size_exponent: None,
            established: None,
        })
    }

    /// Returns the current handshake phase.
    pub const fn state(&self) -> HandshakeState {
        self.state
    }

    /// Returns negotiated properties after establishment.
    pub const fn established(&self) -> Option<EstablishedConnection> {
        self.established
    }

    /// Encodes a TPKT Connection Request and advances to `AwaitingConfirm`.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] when called outside `Idle` or when encoding fails.
    #[cfg(feature = "alloc")]
    pub fn encode_request(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        tpdu_size_exponent: Option<u8>,
        output: &mut Vec<u8>,
    ) -> Result<(), HandshakeError> {
        let connection = self.prepare_request(calling_tsap, called_tsap, tpdu_size_exponent)?;
        encode_connection_packet(ConnectionKind::Request, connection, output)?;
        self.offered_size_exponent = tpdu_size_exponent;
        self.state = HandshakeState::AwaitingConfirm;
        Ok(())
    }

    fn prepare_request<'a>(
        &self,
        calling_tsap: Option<&'a [u8]>,
        called_tsap: Option<&'a [u8]>,
        tpdu_size_exponent: Option<u8>,
    ) -> Result<Class0Connection<'a>, HandshakeError> {
        if self.state != HandshakeState::Idle {
            return Err(HandshakeError::UnexpectedState {
                actual: self.state,
                expected: HandshakeState::Idle,
            });
        }
        Ok(Class0Connection {
            source_reference: self.local_reference,
            calling_tsap,
            called_tsap,
            tpdu_size_exponent,
            ..Class0Connection::default()
        })
    }
    /// Encode an initiating request into caller storage and advance only on success.
    /// # Errors
    /// State/protocol validation or exact capacity failure; state/output remain unchanged.
    ///
    /// ```
    /// use openiec61850_osi::{InitiatorHandshake, ResponderHandshake, decode_connection_packet};
    /// let mut client = InitiatorHandshake::new(1).unwrap();
    /// let mut server = ResponderHandshake::new(2).unwrap();
    /// let mut request = [0; 132];
    /// let n = client.encode_request_into(None, None, Some(10), &mut request).unwrap();
    /// let (request, _) = decode_connection_packet(&request[..n]).unwrap();
    /// let mut confirm = [0; 132];
    /// let (server_connection, n) = server.accept_request_into(&request, None, Some(9), &mut confirm).unwrap();
    /// let (confirm, _) = decode_connection_packet(&confirm[..n]).unwrap();
    /// assert_eq!(client.accept_confirm(&confirm).unwrap().maximum_tpdu_size, 512);
    /// assert_eq!(server_connection.maximum_tpdu_size, 512);
    /// ```
    pub fn encode_request_into(
        &mut self,
        calling_tsap: Option<&[u8]>,
        called_tsap: Option<&[u8]>,
        tpdu_size_exponent: Option<u8>,
        output: &mut [u8],
    ) -> Result<usize, HandshakeSliceError> {
        let connection = self.prepare_request(calling_tsap, called_tsap, tpdu_size_exponent)?;
        let length = encode_connection_packet_into(ConnectionKind::Request, connection, output)?;
        self.offered_size_exponent = tpdu_size_exponent;
        self.state = HandshakeState::AwaitingConfirm;
        Ok(length)
    }

    /// Validates a decoded confirmation and establishes the connection.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] for invalid state, kind, class, references, or negotiation.
    pub fn accept_confirm(
        &mut self,
        confirm: &ConnectionTpdu<'_>,
    ) -> Result<EstablishedConnection, HandshakeError> {
        if self.state != HandshakeState::AwaitingConfirm {
            return Err(HandshakeError::UnexpectedState {
                actual: self.state,
                expected: HandshakeState::AwaitingConfirm,
            });
        }
        if confirm.kind != ConnectionKind::Confirm {
            return Err(HandshakeError::UnexpectedTpduKind(confirm.kind));
        }
        validate_class_zero(confirm)?;
        if confirm.destination_reference != self.local_reference {
            return Err(HandshakeError::InvalidTransportReference(
                confirm.destination_reference,
            ));
        }
        validate_local_reference(confirm.source_reference)?;

        let confirmed = tpdu_size_exponent(confirm)?;
        if let (Some(offered), Some(confirmed)) = (self.offered_size_exponent, confirmed)
            && confirmed > offered
        {
            return Err(HandshakeError::IncreasedTpduSize { offered, confirmed });
        }
        let negotiated = confirmed.or(self.offered_size_exponent);
        let established = EstablishedConnection {
            local_reference: self.local_reference,
            remote_reference: confirm.source_reference,
            maximum_tpdu_size: size_from_exponent(negotiated),
        };
        self.established = Some(established);
        self.state = HandshakeState::Established;
        Ok(established)
    }
}

/// Responding side of a class 0 handshake.
#[derive(Clone, Copy, Debug)]
pub struct ResponderHandshake {
    state: HandshakeState,
    local_reference: u16,
    established: Option<EstablishedConnection>,
}

impl ResponderHandshake {
    /// Creates an idle responder with a locally allocated transport reference.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidTransportReference`] for zero or `0xffff`.
    pub fn new(local_reference: u16) -> Result<Self, HandshakeError> {
        validate_local_reference(local_reference)?;
        Ok(Self {
            state: HandshakeState::Idle,
            local_reference,
            established: None,
        })
    }

    /// Returns the current handshake phase.
    pub const fn state(&self) -> HandshakeState {
        self.state
    }

    /// Returns negotiated properties after establishment.
    pub const fn established(&self) -> Option<EstablishedConnection> {
        self.established
    }

    /// Validates a request, emits its TPKT confirmation, and establishes the connection.
    ///
    /// `maximum_size_exponent` optionally caps the peer's class 0 TPDU-size proposal.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError`] for invalid state, kind, class, references, negotiation, or
    /// encoding.
    #[cfg(feature = "alloc")]
    pub fn accept_request(
        &mut self,
        request: &ConnectionTpdu<'_>,
        responding_tsap: Option<&[u8]>,
        maximum_size_exponent: Option<u8>,
        output: &mut Vec<u8>,
    ) -> Result<EstablishedConnection, HandshakeError> {
        self.accept_request_with_peer_size_extension(
            request,
            responding_tsap,
            maximum_size_exponent,
            false,
            output,
        )
    }

    // Explicit peer compatibility: accept 4096/8192 offers but confirm at most 2048.
    // This is not an extension of the strict X.224 class-0 encoder or initiator.
    #[cfg(feature = "alloc")]
    pub(crate) fn accept_request_with_peer_size_extension(
        &mut self,
        request: &ConnectionTpdu<'_>,
        responding_tsap: Option<&[u8]>,
        maximum_size_exponent: Option<u8>,
        extended_offer: bool,
        output: &mut Vec<u8>,
    ) -> Result<EstablishedConnection, HandshakeError> {
        let (confirmation, established) = self.prepare_confirmation(
            request,
            responding_tsap,
            maximum_size_exponent,
            extended_offer,
        )?;
        encode_connection_packet(ConnectionKind::Confirm, confirmation, output)?;
        self.established = Some(established);
        self.state = HandshakeState::Established;
        Ok(established)
    }
    fn prepare_confirmation<'a>(
        &self,
        request: &ConnectionTpdu<'_>,
        responding_tsap: Option<&'a [u8]>,
        maximum_size_exponent: Option<u8>,
        extended_offer: bool,
    ) -> Result<(Class0Connection<'a>, EstablishedConnection), HandshakeError> {
        if self.state != HandshakeState::Idle {
            return Err(HandshakeError::UnexpectedState {
                actual: self.state,
                expected: HandshakeState::Idle,
            });
        }
        if request.kind != ConnectionKind::Request {
            return Err(HandshakeError::UnexpectedTpduKind(request.kind));
        }
        validate_class_zero(request)?;
        if request.destination_reference != 0 {
            return Err(HandshakeError::InvalidTransportReference(
                request.destination_reference,
            ));
        }
        validate_local_reference(request.source_reference)?;
        if let Some(exponent) = maximum_size_exponent
            && !(7..=11).contains(&exponent)
        {
            return Err(HandshakeError::InvalidTpduSizeParameter);
        }

        let offered = if extended_offer {
            match request.parameter(TPDU_SIZE_PARAMETER)? {
                None => None,
                Some([exponent @ 7..=13]) => Some(*exponent),
                Some(_) => return Err(HandshakeError::InvalidTpduSizeParameter),
            }
        } else {
            tpdu_size_exponent(request)?
        };
        let selected = match (offered, maximum_size_exponent) {
            (Some(offered), Some(maximum)) => Some(offered.min(maximum)),
            (Some(offered), None) => Some(offered.min(11)),
            (None, maximum) => maximum,
        };
        let confirmation = Class0Connection {
            destination_reference: request.source_reference,
            source_reference: self.local_reference,
            called_tsap: responding_tsap,
            tpdu_size_exponent: selected,
            ..Class0Connection::default()
        };
        let established = EstablishedConnection {
            local_reference: self.local_reference,
            remote_reference: request.source_reference,
            maximum_tpdu_size: size_from_exponent(selected),
        };
        Ok((confirmation, established))
    }
    /// Validate a strict class-0 request and write the confirmation into caller storage.
    /// # Errors
    /// Negotiation/state/encoding validation or exact capacity; no state/output change on error.
    pub fn accept_request_into(
        &mut self,
        request: &ConnectionTpdu<'_>,
        responding_tsap: Option<&[u8]>,
        maximum_size_exponent: Option<u8>,
        output: &mut [u8],
    ) -> Result<(EstablishedConnection, usize), HandshakeSliceError> {
        self.accept_request_with_peer_size_extension_into(
            request,
            responding_tsap,
            maximum_size_exponent,
            false,
            output,
        )
    }
    pub(crate) fn accept_request_with_peer_size_extension_into(
        &mut self,
        request: &ConnectionTpdu<'_>,
        responding_tsap: Option<&[u8]>,
        maximum_size_exponent: Option<u8>,
        extended_offer: bool,
        output: &mut [u8],
    ) -> Result<(EstablishedConnection, usize), HandshakeSliceError> {
        let (confirmation, established) = self.prepare_confirmation(
            request,
            responding_tsap,
            maximum_size_exponent,
            extended_offer,
        )?;
        let length = encode_connection_packet_into(ConnectionKind::Confirm, confirmation, output)?;
        self.established = Some(established);
        self.state = HandshakeState::Established;
        Ok((established, length))
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{decode_connection_packet, encode_connection_tpdu};

    #[test]
    fn establishes_both_sides_and_negotiates_smaller_size() {
        let mut initiator = InitiatorHandshake::new(0x1111).expect("valid reference");
        let mut request_packet = Vec::new();
        initiator
            .encode_request(Some(&[1, 0]), Some(&[1, 2]), Some(10), &mut request_packet)
            .expect("request must encode");
        assert_eq!(initiator.state(), HandshakeState::AwaitingConfirm);

        let (request, remainder) =
            decode_connection_packet(&request_packet).expect("request must decode");
        assert_eq!(remainder, []);
        let mut responder = ResponderHandshake::new(0x2222).expect("valid reference");
        let mut confirm_packet = Vec::new();
        let server_connection = responder
            .accept_request(&request, Some(&[1, 2]), Some(9), &mut confirm_packet)
            .expect("request must be accepted");
        assert_eq!(server_connection.maximum_tpdu_size, 512);

        let (confirm, remainder) =
            decode_connection_packet(&confirm_packet).expect("confirm must decode");
        assert_eq!(remainder, []);
        let client_connection = initiator
            .accept_confirm(&confirm)
            .expect("confirm must match");
        assert_eq!(client_connection.maximum_tpdu_size, 512);
        assert_eq!(client_connection.local_reference, 0x1111);
        assert_eq!(client_connection.remote_reference, 0x2222);
        assert_eq!(responder.state(), HandshakeState::Established);
        assert_eq!(initiator.state(), HandshakeState::Established);
    }

    #[test]
    fn preserves_state_when_confirmation_is_invalid() {
        let mut initiator = InitiatorHandshake::new(1).expect("valid reference");
        initiator
            .encode_request(None, None, Some(9), &mut Vec::new())
            .expect("request must encode");
        let mut raw_confirm = Vec::new();
        encode_connection_tpdu(
            ConnectionKind::Confirm,
            Class0Connection {
                destination_reference: 2,
                source_reference: 3,
                tpdu_size_exponent: Some(9),
                ..Class0Connection::default()
            },
            &mut raw_confirm,
        )
        .expect("confirm must encode");
        let confirm = crate::decode_connection_tpdu(&raw_confirm).expect("confirm must decode");

        assert_eq!(
            initiator.accept_confirm(&confirm),
            Err(HandshakeError::InvalidTransportReference(2))
        );
        assert_eq!(initiator.state(), HandshakeState::AwaitingConfirm);
    }

    #[test]
    fn rejects_repeated_handshake_transition() {
        let mut initiator = InitiatorHandshake::new(1).expect("valid reference");
        initiator
            .encode_request(None, None, None, &mut Vec::new())
            .expect("first request");
        assert!(matches!(
            initiator.encode_request(None, None, None, &mut Vec::new()),
            Err(HandshakeError::UnexpectedState { .. })
        ));
    }
}

#[cfg(test)]
mod core_tests;
