//! Manufacturing Message Specification protocol codecs.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.
//!
//! Default `std` includes the complete `alloc` API. Without either feature,
//! Initiate, confirmed/negative codecs, Data, Read/Write, named-list management and
//! InformationReport, resolved type/value checks, file services, ReadJournal and typed client polling
//! use caller memory.
//! Select `alloc` explicitly for complete no_std owned services and IED APIs.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
pub mod association;
pub mod caller_ied;
pub use caller_ied::CallerIedClient;
#[cfg(feature = "alloc")]
pub mod client;
#[cfg(feature = "alloc")]
pub mod client_services;
pub mod confirmed;
#[cfg(feature = "alloc")]
pub mod connection;
pub mod data;
pub mod data_reference;
pub mod error_pdu;
pub mod file_service;
#[cfg(feature = "std")]
mod file_staging;
pub mod iec_values;
#[cfg(feature = "alloc")]
pub mod ied;
pub mod journal;
#[cfg(feature = "alloc")]
pub use ied::IedClient;
#[cfg(feature = "alloc")]
pub mod replay;
pub mod runner;
pub mod server;
pub mod services;
#[cfg(feature = "alloc")]
pub mod stack;
pub mod variable_access;

use core::error::Error;
use core::fmt;

use openiec61850_ber::{Class, DecodeError as BerDecodeError, Tag, Tlv, decode_i64, decode_tlv};

mod initiate;
mod writer;
pub use initiate::{MmsSliceError, encode_initiate_request_into, encode_initiate_response_into};

const INITIATE_REQUEST: Tag = Tag::new(Class::ContextSpecific, true, 8);
const INITIATE_RESPONSE: Tag = Tag::new(Class::ContextSpecific, true, 9);
const LOCAL_DETAIL: Tag = Tag::new(Class::ContextSpecific, false, 0);
const MAX_OUTSTANDING_CALLING: Tag = Tag::new(Class::ContextSpecific, false, 1);
const MAX_OUTSTANDING_CALLED: Tag = Tag::new(Class::ContextSpecific, false, 2);
const NESTING_LEVEL: Tag = Tag::new(Class::ContextSpecific, false, 3);
const INIT_DETAIL: Tag = Tag::new(Class::ContextSpecific, true, 4);
const VERSION: Tag = Tag::new(Class::ContextSpecific, false, 0);
const PARAMETER_CBB: Tag = Tag::new(Class::ContextSpecific, false, 1);
const SERVICES_SUPPORTED: Tag = Tag::new(Class::ContextSpecific, false, 2);

/// Borrowed BER BIT STRING contents without the unused-bits prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitString<'a> {
    /// Number of unused low bits in the final octet (`0..=7`).
    pub unused_bits: u8,
    /// Bit-string octets.
    pub bytes: &'a [u8],
}

/// MMS Initiate Request parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitiateRequest<'a> {
    /// Optional local implementation detail.
    pub local_detail_calling: Option<u32>,
    /// Proposed maximum outstanding requests sent by the caller.
    pub proposed_max_outstanding_calling: u16,
    /// Proposed maximum outstanding requests sent by the called peer.
    pub proposed_max_outstanding_called: u16,
    /// Optional proposed data-structure nesting level.
    pub proposed_nesting_level: Option<u16>,
    /// Proposed MMS version number.
    pub proposed_version: u16,
    /// Proposed parameter capability bits.
    pub proposed_parameter_cbb: BitString<'a>,
    /// Services supported by the caller.
    pub services_supported_calling: BitString<'a>,
}

/// MMS Initiate Response parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitiateResponse<'a> {
    /// Optional negotiated local implementation detail.
    pub local_detail_called: Option<u32>,
    /// Negotiated maximum outstanding requests sent by the caller.
    pub negotiated_max_outstanding_calling: u16,
    /// Negotiated maximum outstanding requests sent by the called peer.
    pub negotiated_max_outstanding_called: u16,
    /// Optional negotiated data-structure nesting level.
    pub negotiated_nesting_level: Option<u16>,
    /// Negotiated MMS version number.
    pub negotiated_version: u16,
    /// Negotiated parameter capability bits.
    pub negotiated_parameter_cbb: BitString<'a>,
    /// Services supported by the called peer.
    pub services_supported_called: BitString<'a>,
}

/// MMS decoder resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    /// Maximum encoded MMS PDU size.
    pub max_pdu_size: usize,
    /// Maximum octets in a capability BIT STRING.
    pub max_capability_octets: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 1024 * 1024,
            max_capability_octets: 128,
        }
    }
}

/// MMS codec error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MmsError {
    /// BER decoding failed.
    Ber(BerDecodeError),
    /// Encoded size overflow or caller buffer capacity.
    BerSlice(openiec61850_ber::SliceEncodeError),
    /// Required field used an unexpected tag.
    UnexpectedTag {
        /// Required tag.
        expected: Tag,
        /// Received tag.
        actual: Tag,
    },
    /// A required field is absent or trailing data is present.
    MissingField(&'static str),
    /// A field that may occur once was repeated.
    DuplicateField(&'static str),
    /// An INTEGER is negative or wider than the target API type.
    IntegerOutOfRange(i64),
    /// BIT STRING unused bits or padding are invalid.
    InvalidBitString,
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for MmsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ber(error) => error.fmt(formatter),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    formatter,
                    "unexpected MMS tag {actual:?}, expected {expected:?}"
                )
            }
            Self::MissingField(field) => write!(formatter, "missing MMS field {field}"),
            Self::DuplicateField(field) => write!(formatter, "duplicate MMS field {field}"),
            Self::IntegerOutOfRange(value) => {
                write!(formatter, "MMS integer {value} is out of range")
            }
            Self::InvalidBitString => formatter.write_str("invalid MMS BIT STRING"),
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "MMS {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for MmsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ber(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BerDecodeError> for MmsError {
    fn from(error: BerDecodeError) -> Self {
        Self::Ber(error)
    }
}

fn expect_tag(tlv: Tlv<'_>, expected: Tag) -> Result<Tlv<'_>, MmsError> {
    if tlv.tag == expected {
        Ok(tlv)
    } else {
        Err(MmsError::UnexpectedTag {
            expected,
            actual: tlv.tag,
        })
    }
}

fn decode_u32(tlv: Tlv<'_>, tag: Tag) -> Result<u32, MmsError> {
    let value = decode_i64(expect_tag(tlv, tag)?.value)?;
    u32::try_from(value).map_err(|_| MmsError::IntegerOutOfRange(value))
}

fn decode_u16(tlv: Tlv<'_>, tag: Tag) -> Result<u16, MmsError> {
    let value = decode_i64(expect_tag(tlv, tag)?.value)?;
    u16::try_from(value).map_err(|_| MmsError::IntegerOutOfRange(value))
}

fn validate_bit_string(value: BitString<'_>) -> Result<(), MmsError> {
    if value.unused_bits > 7
        || (value.bytes.is_empty() && value.unused_bits != 0)
        || (value.unused_bits != 0
            && value
                .bytes
                .last()
                .is_some_and(|last| last & ((1_u8 << value.unused_bits) - 1) != 0))
    {
        Err(MmsError::InvalidBitString)
    } else {
        Ok(())
    }
}

fn decode_bit_string(
    tlv: Tlv<'_>,
    tag: Tag,
    limits: DecodeLimits,
) -> Result<BitString<'_>, MmsError> {
    let tlv = expect_tag(tlv, tag)?;
    let (&unused_bits, bytes) = tlv.value.split_first().ok_or(MmsError::InvalidBitString)?;
    if bytes.len() > limits.max_capability_octets {
        return Err(MmsError::ResourceLimitExceeded {
            resource: "capability octets",
            limit: limits.max_capability_octets,
        });
    }
    let value = BitString { unused_bits, bytes };
    validate_bit_string(value)?;
    Ok(value)
}

#[derive(Clone, Copy)]
struct InitiateFields<'a> {
    local_detail: Option<u32>,
    max_calling: u16,
    max_called: u16,
    nesting: Option<u16>,
    version: u16,
    parameter_cbb: BitString<'a>,
    services: BitString<'a>,
}

#[cfg(feature = "alloc")]
fn encode_initiate(
    tag: Tag,
    value: InitiateFields<'_>,
    output: &mut Vec<u8>,
) -> Result<(), MmsError> {
    writer::append(output, |writer| {
        initiate::encode_initiate(tag, value, writer)
    })
    .map_err(Into::into)
}

/// Encodes an MMS Initiate Request PDU atomically.
///
/// # Errors
///
/// Returns [`MmsError`] for invalid capability BIT STRING values.
#[cfg(feature = "alloc")]
pub fn encode_initiate_request(
    request: InitiateRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), MmsError> {
    encode_initiate(
        INITIATE_REQUEST,
        InitiateFields {
            local_detail: request.local_detail_calling,
            max_calling: request.proposed_max_outstanding_calling,
            max_called: request.proposed_max_outstanding_called,
            nesting: request.proposed_nesting_level,
            version: request.proposed_version,
            parameter_cbb: request.proposed_parameter_cbb,
            services: request.services_supported_calling,
        },
        output,
    )
}

/// Encodes an MMS Initiate Response PDU atomically.
///
/// # Errors
///
/// Returns [`MmsError`] for invalid capability BIT STRING values.
#[cfg(feature = "alloc")]
pub fn encode_initiate_response(
    response: InitiateResponse<'_>,
    output: &mut Vec<u8>,
) -> Result<(), MmsError> {
    encode_initiate(
        INITIATE_RESPONSE,
        InitiateFields {
            local_detail: response.local_detail_called,
            max_calling: response.negotiated_max_outstanding_calling,
            max_called: response.negotiated_max_outstanding_called,
            nesting: response.negotiated_nesting_level,
            version: response.negotiated_version,
            parameter_cbb: response.negotiated_parameter_cbb,
            services: response.services_supported_called,
        },
        output,
    )
}

fn decode_detail(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<(u16, BitString<'_>, BitString<'_>), MmsError> {
    let (version, fields) = decode_tlv(input)?;
    let version = decode_u16(version, VERSION)?;
    let (parameter_cbb, fields) = decode_tlv(fields)?;
    let parameter_cbb = decode_bit_string(parameter_cbb, PARAMETER_CBB, limits)?;
    let (services, fields) = decode_tlv(fields)?;
    let services = decode_bit_string(services, SERVICES_SUPPORTED, limits)?;
    if !fields.is_empty() {
        return Err(MmsError::MissingField("end of initiate detail"));
    }
    Ok((version, parameter_cbb, services))
}

fn decode_initiate(
    input: &[u8],
    tag: Tag,
    limits: DecodeLimits,
) -> Result<InitiateFields<'_>, MmsError> {
    if input.len() > limits.max_pdu_size {
        return Err(MmsError::ResourceLimitExceeded {
            resource: "PDU size",
            limit: limits.max_pdu_size,
        });
    }
    let (initiate, remainder) = decode_tlv(input)?;
    let initiate = expect_tag(initiate, tag)?;
    if !remainder.is_empty() {
        return Err(MmsError::MissingField("single initiate PDU"));
    }
    let mut local_detail = None;
    let mut max_calling = None;
    let mut max_called = None;
    let mut nesting = None;
    let mut detail = None;
    let mut fields = initiate.value;
    while !fields.is_empty() {
        let (field, remainder) = decode_tlv(fields)?;
        match field.tag {
            LOCAL_DETAIL => {
                if local_detail.is_some() {
                    return Err(MmsError::DuplicateField("local detail"));
                }
                local_detail = Some(decode_u32(field, LOCAL_DETAIL)?);
            }
            MAX_OUTSTANDING_CALLING => {
                if max_calling.is_some() {
                    return Err(MmsError::DuplicateField("max outstanding calling"));
                }
                max_calling = Some(decode_u16(field, MAX_OUTSTANDING_CALLING)?);
            }
            MAX_OUTSTANDING_CALLED => {
                if max_called.is_some() {
                    return Err(MmsError::DuplicateField("max outstanding called"));
                }
                max_called = Some(decode_u16(field, MAX_OUTSTANDING_CALLED)?);
            }
            NESTING_LEVEL => {
                if nesting.is_some() {
                    return Err(MmsError::DuplicateField("nesting level"));
                }
                nesting = Some(decode_u16(field, NESTING_LEVEL)?);
            }
            INIT_DETAIL => {
                if detail.is_some() {
                    return Err(MmsError::DuplicateField("initiate detail"));
                }
                detail = Some(decode_detail(field.value, limits)?);
            }
            _ => {
                return Err(MmsError::UnexpectedTag {
                    expected: INIT_DETAIL,
                    actual: field.tag,
                });
            }
        }
        fields = remainder;
    }
    let (version, parameter_cbb, services) =
        detail.ok_or(MmsError::MissingField("initiate detail"))?;
    Ok(InitiateFields {
        local_detail,
        max_calling: max_calling.ok_or(MmsError::MissingField("max outstanding calling"))?,
        max_called: max_called.ok_or(MmsError::MissingField("max outstanding called"))?,
        nesting,
        version,
        parameter_cbb,
        services,
    })
}

/// Decodes an Initiate Request using default resource limits.
///
/// # Errors
///
/// Returns [`MmsError`] for malformed, ambiguous, or oversized input.
pub fn decode_initiate_request(input: &[u8]) -> Result<InitiateRequest<'_>, MmsError> {
    decode_initiate_request_with_limits(input, DecodeLimits::default())
}

/// Decodes an Initiate Request using explicit resource limits.
///
/// # Errors
///
/// Returns [`MmsError`] for malformed, ambiguous, or oversized input.
pub fn decode_initiate_request_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<InitiateRequest<'_>, MmsError> {
    let value = decode_initiate(input, INITIATE_REQUEST, limits)?;
    Ok(InitiateRequest {
        local_detail_calling: value.local_detail,
        proposed_max_outstanding_calling: value.max_calling,
        proposed_max_outstanding_called: value.max_called,
        proposed_nesting_level: value.nesting,
        proposed_version: value.version,
        proposed_parameter_cbb: value.parameter_cbb,
        services_supported_calling: value.services,
    })
}

/// Decodes an Initiate Response using default resource limits.
///
/// # Errors
///
/// Returns [`MmsError`] for malformed, ambiguous, or oversized input.
pub fn decode_initiate_response(input: &[u8]) -> Result<InitiateResponse<'_>, MmsError> {
    decode_initiate_response_with_limits(input, DecodeLimits::default())
}

/// Decodes an Initiate Response using explicit resource limits.
///
/// # Errors
///
/// Returns [`MmsError`] for malformed, ambiguous, or oversized input.
pub fn decode_initiate_response_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<InitiateResponse<'_>, MmsError> {
    let value = decode_initiate(input, INITIATE_RESPONSE, limits)?;
    Ok(InitiateResponse {
        local_detail_called: value.local_detail,
        negotiated_max_outstanding_calling: value.max_calling,
        negotiated_max_outstanding_called: value.max_called,
        negotiated_nesting_level: value.nesting,
        negotiated_version: value.version,
        negotiated_parameter_cbb: value.parameter_cbb,
        services_supported_called: value.services,
    })
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn round_trips_initiate_request() {
        let request = InitiateRequest {
            local_detail_calling: Some(65000),
            proposed_max_outstanding_calling: 5,
            proposed_max_outstanding_called: 5,
            proposed_nesting_level: Some(10),
            proposed_version: 1,
            proposed_parameter_cbb: BitString {
                unused_bits: 5,
                bytes: &[0xf8, 0],
            },
            services_supported_calling: BitString {
                unused_bits: 3,
                bytes: &[0xff, 0xf8],
            },
        };
        let mut encoded = Vec::new();
        encode_initiate_request(request, &mut encoded).expect("initiate request encode");
        assert_eq!(decode_initiate_request(&encoded), Ok(request));
    }

    #[test]
    fn round_trips_initiate_response() {
        let response = InitiateResponse {
            local_detail_called: Some(65000),
            negotiated_max_outstanding_calling: 3,
            negotiated_max_outstanding_called: 4,
            negotiated_nesting_level: Some(8),
            negotiated_version: 1,
            negotiated_parameter_cbb: BitString {
                unused_bits: 5,
                bytes: &[0xe0],
            },
            services_supported_called: BitString {
                unused_bits: 0,
                bytes: &[0xff],
            },
        };
        let mut encoded = Vec::new();
        encode_initiate_response(response, &mut encoded).expect("initiate response encode");
        assert_eq!(decode_initiate_response(&encoded), Ok(response));
    }

    #[test]
    fn rejects_invalid_capability_padding_atomically() {
        let request = InitiateRequest {
            local_detail_calling: None,
            proposed_max_outstanding_calling: 1,
            proposed_max_outstanding_called: 1,
            proposed_nesting_level: None,
            proposed_version: 1,
            proposed_parameter_cbb: BitString {
                unused_bits: 3,
                bytes: &[0xff],
            },
            services_supported_calling: BitString {
                unused_bits: 0,
                bytes: &[],
            },
        };
        let mut output = vec![0xaa];
        assert_eq!(
            encode_initiate_request(request, &mut output),
            Err(MmsError::InvalidBitString)
        );
        assert_eq!(output, [0xaa]);
    }
}
