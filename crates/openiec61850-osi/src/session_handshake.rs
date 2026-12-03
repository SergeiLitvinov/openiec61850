//! Basic X.225 CONNECT/ACCEPT negotiation state machines.
//!
//! Standard baseline: ITU-T X.225 (11/1995), Amendments 1-2 (1997), and Technical
//! Corrigendum 1 (03/2000), clauses 5.8, 7.1, and 7.4.
//! Verification: `OPEN-NORMATIVE`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::{
    SessionConnectionError, SessionConnectionOptions, SessionConnectionSliceError,
    SessionConnectionSpdu, SpduKind, encode_session_connection_into,
};

#[cfg(feature = "alloc")]
use crate::encode_session_connection;

/// Caller-buffer session negotiation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionHandshakeSliceError {
    /// Invalid negotiation or phase.
    Invalid(SessionHandshakeError),
    /// Exact complete CONNECT/ACCEPT output capacity required.
    BufferTooSmall {
        /// Required octets.
        required: usize,
    },
}
impl fmt::Display for SessionHandshakeSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::BufferTooSmall { required } => {
                write!(f, "session handshake requires {required} bytes")
            }
        }
    }
}
impl Error for SessionHandshakeSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::BufferTooSmall { .. } => None,
        }
    }
}
impl From<SessionHandshakeError> for SessionHandshakeSliceError {
    fn from(error: SessionHandshakeError) -> Self {
        Self::Invalid(error)
    }
}
impl From<SessionConnectionSliceError> for SessionHandshakeSliceError {
    fn from(error: SessionConnectionSliceError) -> Self {
        match error {
            SessionConnectionSliceError::Invalid(error) => Self::Invalid(error.into()),
            SessionConnectionSliceError::BufferTooSmall { required } => {
                Self::BufferTooSmall { required }
            }
        }
    }
}

const VERSION_1: u8 = 0x01;
const VERSION_2: u8 = 0x02;
const SUPPORTED_VERSION_MASK: u8 = VERSION_1 | VERSION_2;
const HALF_DUPLEX: u16 = 0x0001;
const DUPLEX: u16 = 0x0002;

/// Observable phase of basic session connection establishment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    /// No CONNECT has been sent or accepted.
    Idle,
    /// Initiator sent CONNECT and is waiting for ACCEPT.
    AwaitingAccept,
    /// CONNECT/ACCEPT negotiation completed.
    Established,
}

/// Negotiated properties of an established basic session connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstablishedSession {
    /// Common protocol options. Unsupported unilateral capability bits are cleared.
    pub protocol_options: u8,
    /// Highest common protocol version, represented as `1` or `2`.
    pub version: u8,
    /// Functional units selected by the responder.
    pub session_requirements: u16,
}

/// Session connection negotiation or transition error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionHandshakeError {
    /// A transition was attempted in the wrong phase.
    UnexpectedState {
        /// Current phase.
        actual: SessionState,
        /// Required phase.
        expected: SessionState,
    },
    /// The semantic SPDU has the wrong kind for the transition.
    UnexpectedSpduKind(SpduKind),
    /// A version mask is empty or contains versions outside the supported baseline.
    InvalidVersionMask(u8),
    /// Initiator and responder have no common supported version.
    NoCommonVersion {
        /// Initiator mask.
        offered: u8,
        /// Responder mask.
        supported: u8,
    },
    /// Both half-duplex and duplex functional units were selected.
    ConflictingDuplexRequirements(u16),
    /// ACCEPT selected functional units not present in CONNECT.
    RequirementsNotOffered {
        /// CONNECT functional units.
        offered: u16,
        /// ACCEPT functional units.
        selected: u16,
    },
    /// ACCEPT repeated a different calling selector.
    CallingSelectorMismatch,
    /// Internal transition data is inconsistent with the observable phase.
    InconsistentState,
    /// CONNECT/ACCEPT parameter encoding failed.
    Connection(SessionConnectionError),
}

impl fmt::Display for SessionHandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedState { actual, expected } => {
                write!(
                    formatter,
                    "session state is {actual:?}, expected {expected:?}"
                )
            }
            Self::UnexpectedSpduKind(kind) => write!(formatter, "unexpected session SPDU {kind:?}"),
            Self::InvalidVersionMask(mask) => {
                write!(formatter, "invalid X.225 version mask 0x{mask:02x}")
            }
            Self::NoCommonVersion { offered, supported } => write!(
                formatter,
                "no common X.225 version: offered 0x{offered:02x}, supported 0x{supported:02x}"
            ),
            Self::ConflictingDuplexRequirements(requirements) => write!(
                formatter,
                "half-duplex and duplex functional units both selected: 0x{requirements:04x}"
            ),
            Self::RequirementsNotOffered { offered, selected } => write!(
                formatter,
                "ACCEPT requirements 0x{selected:04x} are not a subset of CONNECT 0x{offered:04x}"
            ),
            Self::CallingSelectorMismatch => {
                formatter.write_str("ACCEPT calling selector differs from CONNECT")
            }
            Self::InconsistentState => formatter.write_str("inconsistent session handshake state"),
            Self::Connection(error) => write!(formatter, "session connection error: {error}"),
        }
    }
}

impl Error for SessionHandshakeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Connection(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SessionConnectionError> for SessionHandshakeError {
    fn from(error: SessionConnectionError) -> Self {
        Self::Connection(error)
    }
}

fn validate_version_mask(mask: u8) -> Result<(), SessionHandshakeError> {
    if mask == 0 || mask & !SUPPORTED_VERSION_MASK != 0 {
        Err(SessionHandshakeError::InvalidVersionMask(mask))
    } else {
        Ok(())
    }
}

fn validate_requirements(requirements: u16) -> Result<(), SessionHandshakeError> {
    if requirements & (HALF_DUPLEX | DUPLEX) == (HALF_DUPLEX | DUPLEX) {
        Err(SessionHandshakeError::ConflictingDuplexRequirements(
            requirements,
        ))
    } else {
        Ok(())
    }
}

const fn highest_version(common: u8) -> u8 {
    if common & VERSION_2 != 0 { 2 } else { 1 }
}

#[derive(Clone, Debug)]
struct Offer {
    protocol_options: u8,
    versions: u8,
    requirements: u16,
    calling_selector: Option<StoredSelector>,
}

#[derive(Clone)]
struct StoredSelector {
    bytes: [u8; 16],
    len: usize,
}
impl fmt::Debug for StoredSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSelector")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}
impl StoredSelector {
    fn new(value: &[u8]) -> Result<Self, SessionConnectionError> {
        if value.len() > 16 {
            return Err(SessionConnectionError::SessionSelectorTooLong(value.len()));
        }
        let mut bytes = [0; 16];
        bytes[..value.len()].copy_from_slice(value);
        Ok(Self {
            bytes,
            len: value.len(),
        })
    }
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Initiating side of basic CONNECT/ACCEPT negotiation.
#[derive(Clone, Debug)]
pub struct InitiatorSession {
    state: SessionState,
    offer: Option<Offer>,
    established: Option<EstablishedSession>,
}

impl Default for InitiatorSession {
    fn default() -> Self {
        Self::new()
    }
}

impl InitiatorSession {
    /// Creates an idle initiator.
    pub const fn new() -> Self {
        Self {
            state: SessionState::Idle,
            offer: None,
            established: None,
        }
    }

    /// Returns the current phase.
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Returns negotiated properties after establishment.
    pub const fn established(&self) -> Option<EstablishedSession> {
        self.established
    }

    /// Encodes CONNECT and advances to [`SessionState::AwaitingAccept`].
    ///
    /// State and output are preserved on validation or encoding failure.
    ///
    /// # Errors
    ///
    /// Returns [`SessionHandshakeError`] for an invalid phase, version mask, conflicting functional
    /// units, or connection-parameter encoding error.
    #[cfg(feature = "alloc")]
    pub fn encode_connect(
        &mut self,
        options: SessionConnectionOptions<'_>,
        output: &mut Vec<u8>,
    ) -> Result<(), SessionHandshakeError> {
        let offer = self.prepare_connect(options)?;
        encode_session_connection(SpduKind::Connect, options, output)?;
        self.offer = Some(offer);
        self.state = SessionState::AwaitingAccept;
        Ok(())
    }

    /// Encodes CONNECT without allocation and advances only after successful output.
    ///
    /// ```
    /// use openiec61850_osi::{InitiatorSession, SessionConnectionOptions, SessionState};
    /// let mut session = InitiatorSession::new();
    /// let mut output = [0; 64];
    /// let length = session.encode_connect_into(SessionConnectionOptions {
    ///     version: 2, session_requirements: Some(2), ..Default::default()
    /// }, &mut output).unwrap();
    /// assert_eq!(session.state(), SessionState::AwaitingAccept);
    /// assert_eq!(output[0], 13);
    /// assert!(length <= output.len());
    /// ```
    /// # Errors
    /// Invalid phase, negotiation, selectors, lengths or complete output capacity.
    /// Output and state are unchanged on error, allowing retry with larger storage.
    pub fn encode_connect_into(
        &mut self,
        options: SessionConnectionOptions<'_>,
        output: &mut [u8],
    ) -> Result<usize, SessionHandshakeSliceError> {
        let offer = self.prepare_connect(options)?;
        let length = encode_session_connection_into(SpduKind::Connect, options, output)?;
        self.offer = Some(offer);
        self.state = SessionState::AwaitingAccept;
        Ok(length)
    }

    fn prepare_connect(
        &self,
        options: SessionConnectionOptions<'_>,
    ) -> Result<Offer, SessionHandshakeError> {
        if self.state != SessionState::Idle {
            return Err(SessionHandshakeError::UnexpectedState {
                actual: self.state,
                expected: SessionState::Idle,
            });
        }
        validate_version_mask(options.version)?;
        let requirements = options.session_requirements.unwrap_or(0);
        validate_requirements(requirements)?;

        Ok(Offer {
            protocol_options: options.protocol_options,
            versions: options.version,
            requirements,
            calling_selector: options
                .calling_selector
                .map(StoredSelector::new)
                .transpose()?,
        })
    }

    /// Validates ACCEPT and advances to [`SessionState::Established`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionHandshakeError`] for invalid state, kind, negotiation, or selector
    /// reflection. State is preserved on error.
    pub fn accept(
        &mut self,
        accept: &SessionConnectionSpdu<'_>,
    ) -> Result<EstablishedSession, SessionHandshakeError> {
        if self.state != SessionState::AwaitingAccept {
            return Err(SessionHandshakeError::UnexpectedState {
                actual: self.state,
                expected: SessionState::AwaitingAccept,
            });
        }
        if accept.kind != SpduKind::Accept {
            return Err(SessionHandshakeError::UnexpectedSpduKind(accept.kind));
        }
        validate_version_mask(accept.version)?;
        let Some(offer) = self.offer.as_ref() else {
            return Err(SessionHandshakeError::InconsistentState);
        };
        let common_versions = offer.versions & accept.version;
        if common_versions == 0 {
            return Err(SessionHandshakeError::NoCommonVersion {
                offered: offer.versions,
                supported: accept.version,
            });
        }
        let selected_requirements = accept.session_requirements.unwrap_or(0);
        validate_requirements(selected_requirements)?;
        if selected_requirements & !offer.requirements != 0 {
            return Err(SessionHandshakeError::RequirementsNotOffered {
                offered: offer.requirements,
                selected: selected_requirements,
            });
        }
        if let Some(reflected) = accept.calling_selector
            && offer
                .calling_selector
                .as_ref()
                .map(StoredSelector::as_slice)
                != Some(reflected)
        {
            return Err(SessionHandshakeError::CallingSelectorMismatch);
        }

        let established = EstablishedSession {
            protocol_options: offer.protocol_options & accept.protocol_options,
            version: highest_version(common_versions),
            session_requirements: selected_requirements,
        };
        self.established = Some(established);
        self.state = SessionState::Established;
        Ok(established)
    }
}

/// Responding side of basic CONNECT/ACCEPT negotiation.
#[derive(Clone, Debug)]
pub struct ResponderSession {
    state: SessionState,
    established: Option<EstablishedSession>,
}

impl Default for ResponderSession {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponderSession {
    /// Creates an idle responder.
    pub const fn new() -> Self {
        Self {
            state: SessionState::Idle,
            established: None,
        }
    }

    /// Returns the current phase.
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Returns negotiated properties after establishment.
    pub const fn established(&self) -> Option<EstablishedSession> {
        self.established
    }

    /// Validates CONNECT, emits ACCEPT, and establishes the responder.
    ///
    /// `supported_requirements` is intersected with the initiator's proposal. The highest common
    /// version is used by both peers. State and output are preserved on error.
    ///
    /// # Errors
    ///
    /// Returns [`SessionHandshakeError`] for invalid phase, kind, version negotiation, functional
    /// units, or connection-parameter encoding.
    #[allow(
        clippy::too_many_arguments,
        reason = "all X.225 negotiation inputs are distinct protocol fields"
    )]
    #[cfg(feature = "alloc")]
    pub fn accept_connect(
        &mut self,
        connect: &SessionConnectionSpdu<'_>,
        supported_protocol_options: u8,
        supported_versions: u8,
        supported_requirements: u16,
        responding_selector: Option<&[u8]>,
        user_data: Option<&[u8]>,
        output: &mut Vec<u8>,
    ) -> Result<EstablishedSession, SessionHandshakeError> {
        let (options, established) = self.prepare_accept(
            connect,
            supported_protocol_options,
            supported_versions,
            supported_requirements,
            responding_selector,
            user_data,
        )?;
        encode_session_connection(SpduKind::Accept, options, output)?;
        self.established = Some(established);
        self.state = SessionState::Established;
        Ok(established)
    }

    /// Emits ACCEPT in caller storage, committing negotiation only on success.
    /// # Errors
    /// Invalid phase, negotiation, selectors, lengths or complete output capacity.
    /// Both state and output are preserved on error.
    #[allow(
        clippy::too_many_arguments,
        reason = "distinct X.225 negotiation inputs"
    )]
    pub fn accept_connect_into(
        &mut self,
        connect: &SessionConnectionSpdu<'_>,
        supported_protocol_options: u8,
        supported_versions: u8,
        supported_requirements: u16,
        responding_selector: Option<&[u8]>,
        user_data: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<(EstablishedSession, usize), SessionHandshakeSliceError> {
        let (options, established) = self.prepare_accept(
            connect,
            supported_protocol_options,
            supported_versions,
            supported_requirements,
            responding_selector,
            user_data,
        )?;
        let length = encode_session_connection_into(SpduKind::Accept, options, output)?;
        self.established = Some(established);
        self.state = SessionState::Established;
        Ok((established, length))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "distinct X.225 negotiation inputs"
    )]
    fn prepare_accept<'a>(
        &self,
        connect: &SessionConnectionSpdu<'a>,
        supported_protocol_options: u8,
        supported_versions: u8,
        supported_requirements: u16,
        responding_selector: Option<&'a [u8]>,
        user_data: Option<&'a [u8]>,
    ) -> Result<(SessionConnectionOptions<'a>, EstablishedSession), SessionHandshakeError> {
        if self.state != SessionState::Idle {
            return Err(SessionHandshakeError::UnexpectedState {
                actual: self.state,
                expected: SessionState::Idle,
            });
        }
        if connect.kind != SpduKind::Connect {
            return Err(SessionHandshakeError::UnexpectedSpduKind(connect.kind));
        }
        validate_version_mask(connect.version)?;
        validate_version_mask(supported_versions)?;
        validate_requirements(connect.session_requirements.unwrap_or(0))?;
        validate_requirements(supported_requirements)?;

        let common_versions = connect.version & supported_versions;
        if common_versions == 0 {
            return Err(SessionHandshakeError::NoCommonVersion {
                offered: connect.version,
                supported: supported_versions,
            });
        }
        let protocol_options = connect.protocol_options & supported_protocol_options;
        let session_requirements =
            connect.session_requirements.unwrap_or(0) & supported_requirements;
        validate_requirements(session_requirements)?;
        let options = SessionConnectionOptions {
            protocol_options,
            version: common_versions,
            session_requirements: Some(session_requirements),
            calling_selector: connect.calling_selector,
            called_selector: responding_selector,
            user_data,
        };
        let established = EstablishedSession {
            protocol_options,
            version: highest_version(common_versions),
            session_requirements,
        };
        Ok((options, established))
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{decode_session_connection, decode_spdu};

    #[test]
    fn establishes_both_sides_with_highest_common_version() {
        let mut initiator = InitiatorSession::new();
        let mut connect_bytes = Vec::new();
        initiator
            .encode_connect(
                SessionConnectionOptions {
                    protocol_options: 1,
                    version: VERSION_1 | VERSION_2,
                    session_requirements: Some(DUPLEX),
                    calling_selector: Some(&[0, 1]),
                    called_selector: Some(&[0, 1]),
                    user_data: Some(&[0x31, 0]),
                },
                &mut connect_bytes,
            )
            .expect("CONNECT must encode");
        assert_eq!(initiator.state(), SessionState::AwaitingAccept);
        let connect_spdu = decode_spdu(&connect_bytes).expect("CONNECT framing");
        let connect = decode_session_connection(&connect_spdu).expect("CONNECT semantics");

        let mut responder = ResponderSession::new();
        let mut accept_bytes = Vec::new();
        let server = responder
            .accept_connect(
                &connect,
                1,
                VERSION_2,
                DUPLEX,
                Some(&[0, 1]),
                Some(&[0x61, 0]),
                &mut accept_bytes,
            )
            .expect("CONNECT must be accepted");
        let accept_spdu = decode_spdu(&accept_bytes).expect("ACCEPT framing");
        let accept = decode_session_connection(&accept_spdu).expect("ACCEPT semantics");
        let client = initiator.accept(&accept).expect("ACCEPT must negotiate");

        assert_eq!(client, server);
        assert_eq!(client.version, 2);
        assert_eq!(client.session_requirements, DUPLEX);
        assert_eq!(responder.state(), SessionState::Established);
        assert_eq!(initiator.state(), SessionState::Established);
    }

    #[test]
    fn invalid_accept_preserves_initiator_state() {
        let mut initiator = InitiatorSession::new();
        initiator
            .encode_connect(
                SessionConnectionOptions {
                    version: VERSION_2,
                    session_requirements: Some(DUPLEX),
                    calling_selector: Some(&[1]),
                    ..SessionConnectionOptions::default()
                },
                &mut Vec::new(),
            )
            .expect("CONNECT must encode");
        let invalid = SessionConnectionSpdu {
            kind: SpduKind::Accept,
            protocol_options: 0,
            version: VERSION_2,
            session_requirements: Some(0x0004),
            calling_selector: Some(&[1]),
            called_selector: None,
            user_data: None,
        };
        assert_eq!(
            initiator.accept(&invalid),
            Err(SessionHandshakeError::RequirementsNotOffered {
                offered: DUPLEX,
                selected: 0x0004,
            })
        );
        assert_eq!(initiator.state(), SessionState::AwaitingAccept);
        assert_eq!(initiator.established(), None);
    }

    #[test]
    fn no_common_version_preserves_responder_and_output() {
        let connect = SessionConnectionSpdu {
            kind: SpduKind::Connect,
            protocol_options: 0,
            version: VERSION_1,
            session_requirements: Some(DUPLEX),
            calling_selector: None,
            called_selector: None,
            user_data: None,
        };
        let mut responder = ResponderSession::new();
        let mut output = vec![0xaa];
        assert_eq!(
            responder.accept_connect(&connect, 0, VERSION_2, DUPLEX, None, None, &mut output,),
            Err(SessionHandshakeError::NoCommonVersion {
                offered: VERSION_1,
                supported: VERSION_2,
            })
        );
        assert_eq!(output, [0xaa]);
        assert_eq!(responder.state(), SessionState::Idle);
    }
}
