//! Generic connection-oriented Session Protocol Data Unit framing.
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

/// Session Protocol Data Unit identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpduKind {
    /// DATA TRANSFER (DT), SI 1.
    DataTransfer,
    /// CONNECT (CN), SI 13.
    Connect,
    /// ACCEPT (AC), SI 14.
    Accept,
    /// A currently unsupported but structurally decodable SI value.
    Other(u8),
}

impl SpduKind {
    const fn from_identifier(identifier: u8) -> Self {
        match identifier {
            1 => Self::DataTransfer,
            13 => Self::Connect,
            14 => Self::Accept,
            value => Self::Other(value),
        }
    }

    const fn identifier(self) -> u8 {
        match self {
            Self::DataTransfer => 1,
            Self::Connect => 13,
            Self::Accept => 14,
            Self::Other(value) => value,
        }
    }
}

/// One borrowed Session Protocol Data Unit.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Spdu<'a> {
    /// SPDU type selected by the SI octet.
    pub kind: SpduKind,
    /// Parameter field whose size is carried by the LI field.
    pub parameters: &'a [u8],
    /// User information following the parameter field.
    pub user_information: &'a [u8],
}

impl core::fmt::Debug for Spdu<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Spdu")
            .field("kind", &self.kind)
            .field("parameter_len", &self.parameters.len())
            .field("user_information_len", &self.user_information.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Spdu<'a> {
    /// Iterates over top-level PI/PGI units in the parameter field.
    pub const fn parameter_units(&self) -> ParameterUnits<'a> {
        ParameterUnits {
            remaining: self.parameters,
            failed: false,
        }
    }
}

/// One structurally decoded PI or PGI unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParameterUnit<'a> {
    /// PI or PGI identifier code.
    pub code: u8,
    /// Parameter value or nested PI-unit bytes.
    pub value: &'a [u8],
}

/// Iterator over a structurally encoded SPDU parameter field.
#[derive(Clone, Debug)]
pub struct ParameterUnits<'a> {
    remaining: &'a [u8],
    failed: bool,
}

impl<'a> Iterator for ParameterUnits<'a> {
    type Item = Result<ParameterUnit<'a>, SessionDecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining.is_empty() {
            return None;
        }
        match decode_parameter_unit(self.remaining) {
            Ok((unit, remainder)) => {
                self.remaining = remainder;
                Some(Ok(unit))
            }
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

/// Error produced while decoding SPDU framing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionDecodeError {
    /// More bytes are required for an SI, LI, or declared parameter field.
    UnexpectedEof {
        /// Minimum total bytes required.
        needed: usize,
        /// Bytes currently available.
        available: usize,
    },
    /// A three-octet LI encoded a value that requires the one-octet form.
    NonMinimalLength,
}

impl fmt::Display for SessionDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { needed, available } => {
                write!(
                    formatter,
                    "truncated SPDU: need {needed} bytes, have {available}"
                )
            }
            Self::NonMinimalLength => formatter.write_str("non-minimal SPDU length indicator"),
        }
    }
}

impl Error for SessionDecodeError {}

/// Error produced while encoding SPDU framing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEncodeError {
    /// The parameter field exceeds the 16-bit extended LI representation.
    ParametersTooLarge(usize),
}

impl fmt::Display for SessionEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParametersTooLarge(length) => {
                write!(
                    formatter,
                    "SPDU parameter field of {length} bytes exceeds 65535"
                )
            }
        }
    }
}

impl Error for SessionEncodeError {}

fn decode_length(input: &[u8]) -> Result<(usize, usize), SessionDecodeError> {
    let first = *input.first().ok_or(SessionDecodeError::UnexpectedEof {
        needed: 1,
        available: 0,
    })?;
    if first != 0xff {
        return Ok((usize::from(first), 1));
    }
    if input.len() < 3 {
        return Err(SessionDecodeError::UnexpectedEof {
            needed: 3,
            available: input.len(),
        });
    }
    let length = usize::from(u16::from_be_bytes([input[1], input[2]]));
    if length < 255 {
        return Err(SessionDecodeError::NonMinimalLength);
    }
    Ok((length, 3))
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "short length is below 255, long length is checked against u16"
)]
pub(crate) fn unit_header(code: u8, length: usize) -> Result<([u8; 4], usize), SessionEncodeError> {
    let length16 =
        u16::try_from(length).map_err(|_| SessionEncodeError::ParametersTooLarge(length))?;
    if length < 255 {
        Ok(([code, length as u8, 0, 0], 2))
    } else {
        let bytes = length16.to_be_bytes();
        Ok(([code, 0xff, bytes[0], bytes[1]], 4))
    }
}
/// Caller-buffer session framing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionSliceEncodeError {
    /// Original framing validation error.
    Invalid(SessionEncodeError),
    /// Exact complete output length required.
    BufferTooSmall {
        /// Required octets.
        required: usize,
    },
    /// Complete output length is not representable by usize.
    LengthOverflow,
}
impl fmt::Display for SessionSliceEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::BufferTooSmall { required } => {
                write!(f, "session output requires {required} bytes")
            }
            Self::LengthOverflow => f.write_str("session output length overflow"),
        }
    }
}
impl Error for SessionSliceEncodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            _ => None,
        }
    }
}
impl From<SessionEncodeError> for SessionSliceEncodeError {
    fn from(error: SessionEncodeError) -> Self {
        Self::Invalid(error)
    }
}
/// Encode one canonical PI/PGI into caller storage, preserving all bytes on error.
/// # Errors
/// Parameter length, complete-length overflow or exact output capacity failure.
pub fn encode_parameter_unit_into(
    code: u8,
    value: &[u8],
    output: &mut [u8],
) -> Result<usize, SessionSliceEncodeError> {
    let (header, header_len) = unit_header(code, value.len())?;
    let required = header_len
        .checked_add(value.len())
        .ok_or(SessionSliceEncodeError::LengthOverflow)?;
    if output.len() < required {
        return Err(SessionSliceEncodeError::BufferTooSmall { required });
    }
    output[..header_len].copy_from_slice(&header[..header_len]);
    output[header_len..required].copy_from_slice(value);
    Ok(required)
}
/// Encode one SPDU into caller storage with the canonical parameter LI.
/// # Errors
/// Parameter length, complete-length overflow or exact capacity; output is unchanged on error.
pub fn encode_spdu_into(
    kind: SpduKind,
    parameters: &[u8],
    user_information: &[u8],
    output: &mut [u8],
) -> Result<usize, SessionSliceEncodeError> {
    let (header, header_len) = unit_header(kind.identifier(), parameters.len())?;
    let parameters_end = header_len
        .checked_add(parameters.len())
        .ok_or(SessionSliceEncodeError::LengthOverflow)?;
    let required = parameters_end
        .checked_add(user_information.len())
        .ok_or(SessionSliceEncodeError::LengthOverflow)?;
    if output.len() < required {
        return Err(SessionSliceEncodeError::BufferTooSmall { required });
    }
    output[..header_len].copy_from_slice(&header[..header_len]);
    output[header_len..parameters_end].copy_from_slice(parameters);
    output[parameters_end..required].copy_from_slice(user_information);
    Ok(required)
}

/// Decodes a single SPDU from one complete Session TSDU.
///
/// The LI covers only `parameters`; all remaining octets are returned as user information.
/// Concatenated and segmented SPDUs require a higher-level state machine and are not interpreted by
/// this framing function.
///
/// # Errors
///
/// Returns [`SessionDecodeError`] for truncated or non-minimal length indicators and truncated
/// parameter fields.
pub fn decode_spdu(input: &[u8]) -> Result<Spdu<'_>, SessionDecodeError> {
    let identifier = *input.first().ok_or(SessionDecodeError::UnexpectedEof {
        needed: 1,
        available: 0,
    })?;
    let (parameter_len, length_len) = decode_length(&input[1..])?;
    let header_len = 1 + length_len;
    let user_offset = header_len + parameter_len;
    if input.len() < user_offset {
        return Err(SessionDecodeError::UnexpectedEof {
            needed: user_offset,
            available: input.len(),
        });
    }

    Ok(Spdu {
        kind: SpduKind::from_identifier(identifier),
        parameters: &input[header_len..user_offset],
        user_information: &input[user_offset..],
    })
}

/// Decodes one PI or PGI unit and returns the remaining parameter bytes.
///
/// PI and PGI units share the same wire structure; their semantic role depends on the SPDU table.
///
/// # Errors
///
/// Returns [`SessionDecodeError`] for truncated or non-minimal length indicators and truncated
/// values.
pub fn decode_parameter_unit(
    input: &[u8],
) -> Result<(ParameterUnit<'_>, &[u8]), SessionDecodeError> {
    let code = *input.first().ok_or(SessionDecodeError::UnexpectedEof {
        needed: 1,
        available: 0,
    })?;
    let (value_len, length_len) = decode_length(&input[1..])?;
    let header_len = 1 + length_len;
    let unit_len = header_len + value_len;
    if input.len() < unit_len {
        return Err(SessionDecodeError::UnexpectedEof {
            needed: unit_len,
            available: input.len(),
        });
    }
    Ok((
        ParameterUnit {
            code,
            value: &input[header_len..unit_len],
        },
        &input[unit_len..],
    ))
}

/// Appends one canonical PI or PGI unit.
///
/// # Errors
///
/// Returns [`SessionEncodeError::ParametersTooLarge`] when `value` exceeds 65535 octets.
#[cfg(feature = "alloc")]
pub fn encode_parameter_unit(
    code: u8,
    value: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), SessionEncodeError> {
    let (header, length) = unit_header(code, value.len())?;
    output.extend_from_slice(&header[..length]);
    output.extend_from_slice(value);
    Ok(())
}

/// Appends one SPDU using the canonical LI representation.
///
/// # Errors
///
/// Returns [`SessionEncodeError::ParametersTooLarge`] when `parameters` exceeds 65535 octets.
#[cfg(feature = "alloc")]
pub fn encode_spdu(
    kind: SpduKind,
    parameters: &[u8],
    user_information: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), SessionEncodeError> {
    let (header, length) = unit_header(kind.identifier(), parameters.len())?;
    output.extend_from_slice(&header[..length]);
    output.extend_from_slice(parameters);
    output.extend_from_slice(user_information);
    Ok(())
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn round_trips_data_transfer_spdu() {
        let mut encoded = Vec::new();
        encode_spdu(SpduKind::DataTransfer, &[], &[0x61, 1, 0], &mut encoded)
            .expect("small SPDU must encode");
        assert_eq!(encoded, [1, 0, 0x61, 1, 0]);

        let decoded = decode_spdu(&encoded).expect("SPDU must decode");
        assert_eq!(decoded.kind, SpduKind::DataTransfer);
        assert_eq!(decoded.parameters, []);
        assert_eq!(decoded.user_information, [0x61, 1, 0]);
    }

    #[test]
    fn round_trips_extended_parameter_length() {
        let parameters = vec![0xaa; 255];
        let mut encoded = Vec::new();
        encode_spdu(SpduKind::Connect, &parameters, &[0xbb], &mut encoded)
            .expect("extended SPDU must encode");
        assert_eq!(&encoded[..4], &[13, 0xff, 0, 0xff]);

        let decoded = decode_spdu(&encoded).expect("SPDU must decode");
        assert_eq!(decoded.parameters, parameters);
        assert_eq!(decoded.user_information, [0xbb]);
    }

    #[test]
    fn rejects_truncated_and_non_minimal_lengths() {
        assert_eq!(
            decode_spdu(&[13, 3, 0xaa]),
            Err(SessionDecodeError::UnexpectedEof {
                needed: 5,
                available: 3,
            })
        );
        assert_eq!(
            decode_spdu(&[13, 0xff, 0, 254]),
            Err(SessionDecodeError::NonMinimalLength)
        );
    }

    #[test]
    fn rejects_oversized_parameters_without_partial_output() {
        let parameters = vec![0; usize::from(u16::MAX) + 1];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_spdu(SpduKind::Accept, &parameters, &[], &mut output),
            Err(SessionEncodeError::ParametersTooLarge(parameters.len()))
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn iterates_nested_connect_parameter_groups() {
        let connect_accept_item = [19, 1, 0, 22, 1, 2];
        let mut parameters = Vec::new();
        encode_parameter_unit(5, &connect_accept_item, &mut parameters).expect("group must encode");
        encode_parameter_unit(20, &[0, 2], &mut parameters).expect("PI must encode");
        encode_parameter_unit(193, &[0x31, 0], &mut parameters).expect("user data must encode");

        let mut encoded = Vec::new();
        encode_spdu(SpduKind::Connect, &parameters, &[], &mut encoded)
            .expect("CONNECT must encode");
        let decoded = decode_spdu(&encoded).expect("CONNECT must decode");
        let units = decoded
            .parameter_units()
            .collect::<Result<Vec<_>, _>>()
            .expect("parameters must decode");
        assert_eq!(units.len(), 3);
        assert_eq!(units[0].code, 5);
        assert_eq!(units[0].value, connect_accept_item);

        let nested = decode_parameter_unit(units[0].value).expect("nested PI must decode");
        assert_eq!(
            nested.0,
            ParameterUnit {
                code: 19,
                value: &[0]
            }
        );
        assert_eq!(nested.1, [22, 1, 2]);
        assert_eq!(
            units[2],
            ParameterUnit {
                code: 193,
                value: &[0x31, 0]
            }
        );
    }

    #[test]
    fn parameter_iterator_stops_after_malformed_unit() {
        let spdu = Spdu {
            kind: SpduKind::Connect,
            parameters: &[20, 2, 0],
            user_information: &[],
        };
        let mut units = spdu.parameter_units();
        assert!(matches!(
            units.next(),
            Some(Err(SessionDecodeError::UnexpectedEof { .. }))
        ));
        assert!(units.next().is_none());
    }
}
