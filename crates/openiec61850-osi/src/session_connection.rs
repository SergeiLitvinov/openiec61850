//! CONNECT and ACCEPT SPDU parameter semantics used by the upper-layer association.
//!
//! Standard baseline: ITU-T X.225 (11/1995), Amendments 1-2 (1997), and Technical
//! Corrigendum 1 (03/2000).
//! Verification: `OPEN-NORMATIVE`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::{
    ParameterUnit, SessionDecodeError, SessionEncodeError, Spdu, SpduKind, decode_parameter_unit,
};

use crate::session::unit_header;

const CONNECT_ACCEPT_ITEM: u8 = 5;
const PROTOCOL_OPTIONS: u8 = 19;
const SESSION_REQUIREMENTS: u8 = 20;
const VERSION_NUMBER: u8 = 22;
const CALLING_SESSION_SELECTOR: u8 = 51;
const CALLED_SESSION_SELECTOR: u8 = 52;
const USER_DATA: u8 = 193;
const MAX_SESSION_SELECTOR_LEN: usize = 16;

/// Decoded CONNECT or ACCEPT parameters relevant to the basic duplex profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionConnectionSpdu<'a> {
    /// CONNECT or ACCEPT.
    pub kind: SpduKind,
    /// Protocol-options bit field. The default is zero.
    pub protocol_options: u8,
    /// Session protocol version bit field. The default selects version 1.
    pub version: u8,
    /// Proposed or selected functional units.
    pub session_requirements: Option<u16>,
    /// Calling session selector.
    pub calling_selector: Option<&'a [u8]>,
    /// Called or responding session selector.
    pub called_selector: Option<&'a [u8]>,
    /// Presentation-layer connection data carried in PGI 193.
    pub user_data: Option<&'a [u8]>,
}

/// Values used to encode a CONNECT or ACCEPT SPDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionConnectionOptions<'a> {
    /// Protocol-options bit field.
    pub protocol_options: u8,
    /// Version-number bit field; IEC 61850 profiles normally select version 2 (`0x02`).
    pub version: u8,
    /// Proposed or selected functional units.
    pub session_requirements: Option<u16>,
    /// Calling session selector.
    pub calling_selector: Option<&'a [u8]>,
    /// Called or responding session selector.
    pub called_selector: Option<&'a [u8]>,
    /// Presentation-layer connection data.
    pub user_data: Option<&'a [u8]>,
}

impl Default for SessionConnectionOptions<'_> {
    fn default() -> Self {
        Self {
            protocol_options: 0,
            version: 1,
            session_requirements: None,
            calling_selector: None,
            called_selector: None,
            user_data: None,
        }
    }
}

/// Semantic CONNECT/ACCEPT decoding or encoding error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionConnectionError {
    /// SPDU framing or parameter-unit decoding failed.
    Decode(SessionDecodeError),
    /// SPDU or parameter-unit encoding failed.
    Encode(SessionEncodeError),
    /// A non-CONNECT/non-ACCEPT SPDU was supplied.
    UnexpectedSpduKind(SpduKind),
    /// A fixed-size parameter carried the wrong number of octets.
    InvalidParameterLength {
        /// PI/PGI code.
        code: u8,
        /// Required length.
        expected: usize,
        /// Received length.
        actual: usize,
    },
    /// A session selector exceeded the X.225 16-octet limit.
    SessionSelectorTooLong(usize),
}

impl fmt::Display for SessionConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(error) => write!(formatter, "session parameter error: {error}"),
            Self::Encode(error) => write!(formatter, "session encoding error: {error}"),
            Self::UnexpectedSpduKind(kind) => {
                write!(formatter, "expected CONNECT or ACCEPT SPDU, got {kind:?}")
            }
            Self::InvalidParameterLength {
                code,
                expected,
                actual,
            } => write!(
                formatter,
                "session parameter {code} has length {actual}, expected {expected}"
            ),
            Self::SessionSelectorTooLong(length) => {
                write!(
                    formatter,
                    "session selector length {length} exceeds 16 octets"
                )
            }
        }
    }
}

impl Error for SessionConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SessionDecodeError> for SessionConnectionError {
    fn from(error: SessionDecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<SessionEncodeError> for SessionConnectionError {
    fn from(error: SessionEncodeError) -> Self {
        Self::Encode(error)
    }
}

fn one_octet(unit: ParameterUnit<'_>) -> Result<u8, SessionConnectionError> {
    match unit.value {
        [value] => Ok(*value),
        value => Err(SessionConnectionError::InvalidParameterLength {
            code: unit.code,
            expected: 1,
            actual: value.len(),
        }),
    }
}

/// Decodes the basic CONNECT/ACCEPT parameter profile.
///
/// Unknown PI/PGI units are preserved by [`Spdu`] but ignored by this profile. When a parameter is
/// duplicated, its last value is used.
///
/// # Errors
///
/// Returns [`SessionConnectionError`] for the wrong SPDU kind, malformed units, invalid fixed-size
/// parameters, or oversized selectors.
pub fn decode_session_connection<'a>(
    spdu: &Spdu<'a>,
) -> Result<SessionConnectionSpdu<'a>, SessionConnectionError> {
    if !matches!(spdu.kind, SpduKind::Connect | SpduKind::Accept) {
        return Err(SessionConnectionError::UnexpectedSpduKind(spdu.kind));
    }

    let mut decoded = SessionConnectionSpdu {
        kind: spdu.kind,
        protocol_options: 0,
        version: 1,
        session_requirements: None,
        calling_selector: None,
        called_selector: None,
        user_data: None,
    };
    for unit in spdu.parameter_units() {
        let unit = unit?;
        match unit.code {
            CONNECT_ACCEPT_ITEM => {
                let mut nested = unit.value;
                while !nested.is_empty() {
                    let (parameter, remainder) = decode_parameter_unit(nested)?;
                    match parameter.code {
                        PROTOCOL_OPTIONS => decoded.protocol_options = one_octet(parameter)?,
                        VERSION_NUMBER => decoded.version = one_octet(parameter)?,
                        _ => {}
                    }
                    nested = remainder;
                }
            }
            SESSION_REQUIREMENTS => match unit.value {
                [high, low] => {
                    decoded.session_requirements = Some(u16::from_be_bytes([*high, *low]));
                }
                value => {
                    return Err(SessionConnectionError::InvalidParameterLength {
                        code: unit.code,
                        expected: 2,
                        actual: value.len(),
                    });
                }
            },
            CALLING_SESSION_SELECTOR | CALLED_SESSION_SELECTOR
                if unit.value.len() > MAX_SESSION_SELECTOR_LEN =>
            {
                return Err(SessionConnectionError::SessionSelectorTooLong(
                    unit.value.len(),
                ));
            }
            CALLING_SESSION_SELECTOR => decoded.calling_selector = Some(unit.value),
            CALLED_SESSION_SELECTOR => decoded.called_selector = Some(unit.value),
            USER_DATA => decoded.user_data = Some(unit.value),
            _ => {}
        }
    }
    Ok(decoded)
}

/// Caller-buffer CONNECT/ACCEPT encoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionConnectionSliceError {
    /// Invalid connection kind, selector or parameter length.
    Invalid(SessionConnectionError),
    /// Exact complete output capacity required.
    BufferTooSmall {
        /// Required octets.
        required: usize,
    },
}
impl fmt::Display for SessionConnectionSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::BufferTooSmall { required } => {
                write!(f, "session connection requires {required} bytes")
            }
        }
    }
}
impl Error for SessionConnectionSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::BufferTooSmall { .. } => None,
        }
    }
}
impl From<SessionConnectionError> for SessionConnectionSliceError {
    fn from(error: SessionConnectionError) -> Self {
        Self::Invalid(error)
    }
}

type EncodedParameter<'a> = ([u8; 4], usize, &'a [u8]);

struct ConnectionPlan<'a> {
    header: [u8; 4],
    header_len: usize,
    fixed: [u8; 12],
    fixed_len: usize,
    parts: [Option<EncodedParameter<'a>>; 3],
    required: usize,
}
impl<'a> ConnectionPlan<'a> {
    fn new(
        kind: SpduKind,
        options: SessionConnectionOptions<'a>,
    ) -> Result<Self, SessionConnectionError> {
        if !matches!(kind, SpduKind::Connect | SpduKind::Accept) {
            return Err(SessionConnectionError::UnexpectedSpduKind(kind));
        }
        for selector in [options.calling_selector, options.called_selector]
            .into_iter()
            .flatten()
        {
            if selector.len() > MAX_SESSION_SELECTOR_LEN {
                return Err(SessionConnectionError::SessionSelectorTooLong(
                    selector.len(),
                ));
            }
        }
        let mut fixed = [
            CONNECT_ACCEPT_ITEM,
            6,
            PROTOCOL_OPTIONS,
            1,
            options.protocol_options,
            VERSION_NUMBER,
            1,
            options.version,
            SESSION_REQUIREMENTS,
            2,
            0,
            0,
        ];
        let fixed_len = if let Some(requirements) = options.session_requirements {
            fixed[10..12].copy_from_slice(&requirements.to_be_bytes());
            12
        } else {
            8
        };
        let mut parameter_len = fixed_len;
        let mut parts = [None; 3];
        for (index, (code, value)) in [
            (CALLING_SESSION_SELECTOR, options.calling_selector),
            (CALLED_SESSION_SELECTOR, options.called_selector),
            (USER_DATA, options.user_data),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(value) = value {
                let (header, header_len) = unit_header(code, value.len())?;
                // Each part is at most 65539 bytes; three parts plus the fixed group
                // fit usize on every supported (at least 32-bit) target.
                parameter_len += header_len + value.len();
                parts[index] = Some((header, header_len, value));
            }
        }
        let (header, header_len) = unit_header(
            match kind {
                SpduKind::Connect => 13,
                SpduKind::Accept => 14,
                _ => unreachable!("connection kind was validated"),
            },
            parameter_len,
        )?;
        Ok(Self {
            header,
            header_len,
            fixed,
            fixed_len,
            parts,
            required: header_len + parameter_len,
        })
    }
    fn write(&self, output: &mut [u8]) {
        output[..self.header_len].copy_from_slice(&self.header[..self.header_len]);
        let mut offset = self.header_len;
        output[offset..offset + self.fixed_len].copy_from_slice(&self.fixed[..self.fixed_len]);
        offset += self.fixed_len;
        for (header, header_len, value) in self.parts.iter().flatten() {
            output[offset..offset + header_len].copy_from_slice(&header[..*header_len]);
            offset += header_len;
            output[offset..offset + value.len()].copy_from_slice(value);
            offset += value.len();
        }
    }
}

/// Encodes CONNECT or ACCEPT directly into caller storage without allocation.
///
/// All validation and capacity checks precede writes. Bytes after the returned
/// length are preserved. Absent and present-empty parameters remain distinct.
/// # Errors
/// Invalid kind, selectors, parameter length or insufficient complete output capacity.
pub fn encode_session_connection_into(
    kind: SpduKind,
    options: SessionConnectionOptions<'_>,
    output: &mut [u8],
) -> Result<usize, SessionConnectionSliceError> {
    let plan = ConnectionPlan::new(kind, options)?;
    if output.len() < plan.required {
        return Err(SessionConnectionSliceError::BufferTooSmall {
            required: plan.required,
        });
    }
    plan.write(output);
    Ok(plan.required)
}

/// Appends the basic CONNECT or ACCEPT parameter profile.
/// # Errors
/// Invalid kind, oversized selectors or parameter fields exceeding X.225 lengths.
#[cfg(feature = "alloc")]
pub fn encode_session_connection(
    kind: SpduKind,
    options: SessionConnectionOptions<'_>,
    output: &mut Vec<u8>,
) -> Result<(), SessionConnectionError> {
    let plan = ConnectionPlan::new(kind, options)?;
    let offset = output.len();
    output.resize(offset + plan.required, 0);
    plan.write(&mut output[offset..]);
    Ok(())
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::decode_spdu;

    #[test]
    fn round_trips_iec_style_connect() {
        let options = SessionConnectionOptions {
            protocol_options: 0,
            version: 2,
            session_requirements: Some(2),
            calling_selector: Some(&[0, 1]),
            called_selector: Some(&[0, 1]),
            user_data: Some(&[0x31, 0]),
        };
        let mut encoded = Vec::new();
        encode_session_connection(SpduKind::Connect, options, &mut encoded)
            .expect("CONNECT must encode");

        assert_eq!(encoded[0], 13);
        let spdu = decode_spdu(&encoded).expect("CONNECT must decode");
        let decoded = decode_session_connection(&spdu).expect("parameters must decode");
        assert_eq!(decoded.kind, SpduKind::Connect);
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.session_requirements, Some(2));
        assert_eq!(decoded.calling_selector, Some(&[0, 1][..]));
        assert_eq!(decoded.called_selector, Some(&[0, 1][..]));
        assert_eq!(decoded.user_data, Some(&[0x31, 0][..]));
    }

    #[test]
    fn uses_defaults_when_connect_accept_item_is_absent() {
        let spdu = Spdu {
            kind: SpduKind::Accept,
            parameters: &[],
            user_information: &[],
        };
        let decoded = decode_session_connection(&spdu).expect("defaults are valid");
        assert_eq!(decoded.protocol_options, 0);
        assert_eq!(decoded.version, 1);
    }

    #[test]
    fn rejects_oversized_selector_without_partial_output() {
        let selector = [0; 17];
        let options = SessionConnectionOptions {
            calling_selector: Some(&selector),
            ..SessionConnectionOptions::default()
        };
        let mut output = vec![0xaa];
        assert_eq!(
            encode_session_connection(SpduKind::Connect, options, &mut output),
            Err(SessionConnectionError::SessionSelectorTooLong(17))
        );
        assert_eq!(output, [0xaa]);
    }
}
