//! Basic normal-mode OSI presentation connection PDUs.
//!
//! Standard baseline: ITU-T X.226 (07/1994), Amendments 1-2 (1997), and
//! Corrigendum 1 (07/2015); formal ASN.1 module `ISO8823-PRESENTATION`.
//! Verification: `OPEN-NORMATIVE`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
pub mod connection;
pub mod runner;

use core::error::Error;
use core::fmt;

use openiec61850_ber::{
    Class, DecodeError as BerDecodeError, EncodeError as BerEncodeError, Tag, Tlv, decode_i64,
    decode_tlv,
};

#[cfg(feature = "alloc")]
use openiec61850_ber::{ObjectIdentifier, encode_tlv};
mod borrowed;
pub use borrowed::{
    BorrowedPresentationDataValue, BorrowedPresentationValues, PresentationSliceError,
    encode_fully_encoded_data_into, encode_presentation_data_into, encode_provider_abort_into,
    encode_simply_encoded_data_into,
};

mod borrowed_abort;
pub use borrowed_abort::{
    BorrowedContextIdentifierMapping, BorrowedContextMappings, BorrowedContextMappingsIter,
    BorrowedUserAbort, DecodedBorrowedUserAbort, decode_user_abort_borrowed,
    encode_user_abort_into,
};
mod borrowed_connection;
pub use borrowed_connection::{
    BorrowedConnectAccept, BorrowedConnectRequest, BorrowedContextDefinition,
    BorrowedContextResult, BorrowedContextResults, BorrowedContextResultsIter, BorrowedContexts,
    BorrowedContextsIter, BorrowedTransferSyntaxes, BorrowedTransferSyntaxesIter,
    DecodedBorrowedConnectAccept, DecodedBorrowedConnectRequest, decode_connect_accept_borrowed,
    decode_connect_request_borrowed, encode_connect_accept_into, encode_connect_request_into,
};

const UNIVERSAL_INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const UNIVERSAL_OBJECT_IDENTIFIER: Tag = Tag::new(Class::Universal, false, 6);
const UNIVERSAL_SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const UNIVERSAL_SET: Tag = Tag::new(Class::Universal, true, 17);
const MODE_SELECTOR: Tag = Tag::new(Class::ContextSpecific, true, 0);
const MODE_VALUE: Tag = Tag::new(Class::ContextSpecific, false, 0);
const NORMAL_MODE_PARAMETERS: Tag = Tag::new(Class::ContextSpecific, true, 2);
const CALLING_SELECTOR: Tag = Tag::new(Class::ContextSpecific, false, 1);
const CALLED_SELECTOR: Tag = Tag::new(Class::ContextSpecific, false, 2);
const RESPONDING_SELECTOR: Tag = Tag::new(Class::ContextSpecific, false, 3);
const CONTEXT_DEFINITION_LIST: Tag = Tag::new(Class::ContextSpecific, true, 4);
const CONTEXT_RESULT_LIST: Tag = Tag::new(Class::ContextSpecific, true, 5);
const CONTEXT_RESULT: Tag = Tag::new(Class::ContextSpecific, false, 0);
const TRANSFER_SYNTAX_NAME: Tag = Tag::new(Class::ContextSpecific, false, 1);
const PROVIDER_REASON: Tag = Tag::new(Class::ContextSpecific, false, 2);
const SINGLE_ASN1_TYPE: Tag = Tag::new(Class::ContextSpecific, true, 0);
const OCTET_ALIGNED: Tag = Tag::new(Class::ContextSpecific, false, 1);
const ARBITRARY: Tag = Tag::new(Class::ContextSpecific, false, 2);
const FULLY_ENCODED_DATA: Tag = Tag::new(Class::Application, true, 1);
const SIMPLY_ENCODED_DATA: Tag = Tag::new(Class::Application, false, 0);
const USER_ABORT_NORMAL_MODE: Tag = Tag::new(Class::ContextSpecific, true, 0);
const CONTEXT_IDENTIFIER_LIST: Tag = Tag::new(Class::ContextSpecific, true, 0);
const ABORT_REASON: Tag = Tag::new(Class::ContextSpecific, false, 0);
const EVENT_IDENTIFIER: Tag = Tag::new(Class::ContextSpecific, false, 1);

/// Allocation and input-size limits applied by presentation decoders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    /// Maximum encoded PPDU or user-data size in octets.
    pub max_pdu_size: usize,
    /// Maximum number of presentation contexts or context results.
    pub max_contexts: usize,
    /// Maximum transfer syntaxes accepted in one context definition.
    pub max_transfer_syntaxes_per_context: usize,
    /// Maximum number of PDV-list entries in fully encoded user data.
    pub max_pdvs: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 1024 * 1024,
            max_contexts: 128,
            max_transfer_syntaxes_per_context: 16,
            max_pdvs: 128,
        }
    }
}

/// Proposed presentation context.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct ContextDefinition {
    /// Positive presentation-context identifier.
    pub identifier: i64,
    /// Abstract syntax offered in this context.
    pub abstract_syntax: ObjectIdentifier,
    /// Ordered transfer syntaxes acceptable for the abstract syntax.
    pub transfer_syntaxes: Vec<ObjectIdentifier>,
}

/// One fully-encoded presentation data value using `single-ASN1-type`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PresentationData<'a> {
    /// Presentation context used to interpret the encoded value.
    pub context_identifier: i64,
    /// Complete BER encoding of the upper-layer ASN.1 value.
    pub single_asn1_type: &'a [u8],
}

impl core::fmt::Debug for PresentationData<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PresentationData")
            .field("context_identifier", &self.context_identifier)
            .field("encoded_len", &self.single_asn1_type.len())
            .finish_non_exhaustive()
    }
}

/// Encoding alternative carried by a presentation data value (PDV).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresentationValue<'a> {
    /// Complete encoding of the ASN.1 type associated with the context.
    SingleAsn1Type(&'a [u8]),
    /// Octet-aligned contents.
    OctetAligned(&'a [u8]),
    /// Bit-aligned contents and the number of unused low bits in the last octet.
    Arbitrary {
        /// Number of unused bits (`0..=7`).
        unused_bits: u8,
        /// Bit-string octets, excluding the BER unused-bits prefix.
        bytes: &'a [u8],
    },
}

/// One X.226 PDV-list entry.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct PresentationDataValue<'a> {
    /// Explicit transfer syntax when it cannot be inferred from the context.
    pub transfer_syntax: Option<ObjectIdentifier>,
    /// Presentation context used to interpret the value.
    pub context_identifier: i64,
    /// Encoded presentation value.
    pub value: PresentationValue<'a>,
}

/// Transfer syntax associated with a presentation context during user abort.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct ContextIdentifierMapping {
    /// Presentation context identifier.
    pub context_identifier: i64,
    /// Transfer syntax in use for the context.
    pub transfer_syntax: ObjectIdentifier,
}

/// Values used to encode a normal-mode ARU-PPDU.
#[derive(Clone, Copy, Debug)]
#[cfg(feature = "alloc")]
pub struct UserAbort<'a> {
    /// Optional list describing the active presentation contexts.
    pub contexts: &'a [ContextIdentifierMapping],
    /// Optional presentation-user data.
    pub user_data: Option<PresentationData<'a>>,
}

/// Decoded normal-mode ARU-PPDU.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct DecodedUserAbort<'a> {
    /// Active presentation contexts supplied by the aborting user.
    pub contexts: Vec<ContextIdentifierMapping>,
    /// Optional presentation-user data.
    pub user_data: Option<PresentationData<'a>>,
}

/// X.226 provider-abort reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum AbortReason {
    /// No more specific reason is available.
    NotSpecified = 0,
    /// The received PPDU was not recognized.
    UnrecognizedPpdu = 1,
    /// The PPDU was not expected in the current state.
    UnexpectedPpdu = 2,
    /// The session primitive was not expected.
    UnexpectedSessionServicePrimitive = 3,
    /// A PPDU parameter was not recognized.
    UnrecognizedPpduParameter = 4,
    /// A PPDU parameter was not expected.
    UnexpectedPpduParameter = 5,
    /// A PPDU parameter value was invalid.
    InvalidPpduParameterValue = 6,
}

impl TryFrom<i64> for AbortReason {
    type Error = PresentationError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::NotSpecified),
            1 => Ok(Self::UnrecognizedPpdu),
            2 => Ok(Self::UnexpectedPpdu),
            3 => Ok(Self::UnexpectedSessionServicePrimitive),
            4 => Ok(Self::UnrecognizedPpduParameter),
            5 => Ok(Self::UnexpectedPpduParameter),
            6 => Ok(Self::InvalidPpduParameterValue),
            _ => Err(PresentationError::InvalidAbortReason(value)),
        }
    }
}

/// Provider-generated ARP-PPDU.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProviderAbort {
    /// Optional provider abort reason.
    pub reason: Option<AbortReason>,
    /// Optional X.226 event identifier (`0..=32`).
    pub event_identifier: Option<i64>,
}

/// Values used to encode a normal-mode CP-type.
#[derive(Clone, Copy, Debug)]
#[cfg(feature = "alloc")]
pub struct ConnectRequest<'a> {
    /// Optional calling presentation selector.
    pub calling_selector: Option<&'a [u8]>,
    /// Optional called presentation selector.
    pub called_selector: Option<&'a [u8]>,
    /// Proposed presentation contexts.
    pub contexts: &'a [ContextDefinition],
    /// Optional initial ACSE user data.
    pub user_data: Option<PresentationData<'a>>,
}

/// Decoded normal-mode CP-type.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct DecodedConnectRequest<'a> {
    /// Optional calling presentation selector.
    pub calling_selector: Option<&'a [u8]>,
    /// Optional called presentation selector.
    pub called_selector: Option<&'a [u8]>,
    /// Proposed presentation contexts.
    pub contexts: Vec<ContextDefinition>,
    /// Optional initial ACSE user data.
    pub user_data: Option<PresentationData<'a>>,
}

/// Result of negotiating one proposed presentation context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum ContextResultKind {
    /// The proposed context was accepted.
    Acceptance = 0,
    /// The presentation user rejected the context.
    UserRejection = 1,
    /// The presentation provider rejected the context.
    ProviderRejection = 2,
}

impl TryFrom<i64> for ContextResultKind {
    type Error = PresentationError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Acceptance),
            1 => Ok(Self::UserRejection),
            2 => Ok(Self::ProviderRejection),
            _ => Err(PresentationError::InvalidContextResult(value)),
        }
    }
}

/// Negotiation result corresponding by position to one proposed context.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct ContextResult {
    /// Acceptance or rejection result.
    pub result: ContextResultKind,
    /// Selected transfer syntax, required for accepted contexts.
    pub transfer_syntax: Option<ObjectIdentifier>,
    /// Optional X.226 provider-reason integer.
    pub provider_reason: Option<i64>,
}

/// Values used to encode a normal-mode CPA-type.
#[derive(Clone, Copy, Debug)]
#[cfg(feature = "alloc")]
pub struct ConnectAccept<'a> {
    /// Optional responding presentation selector.
    pub responding_selector: Option<&'a [u8]>,
    /// Results corresponding to the proposed contexts in CP order.
    pub context_results: &'a [ContextResult],
    /// Optional responding ACSE user data.
    pub user_data: Option<PresentationData<'a>>,
}

/// Decoded normal-mode CPA-type.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct DecodedConnectAccept<'a> {
    /// Optional responding presentation selector.
    pub responding_selector: Option<&'a [u8]>,
    /// Results corresponding to the proposed contexts in CP order.
    pub context_results: Vec<ContextResult>,
    /// Optional responding ACSE user data.
    pub user_data: Option<PresentationData<'a>>,
}

/// Presentation PDU codec error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PresentationError {
    /// BER framing or primitive decoding failed.
    BerDecode(BerDecodeError),
    /// BER primitive encoding failed.
    BerEncode(BerEncodeError),
    /// BER caller-buffer encoded length/capacity failed.
    BerSlice(openiec61850_ber::SliceEncodeError),
    /// A required field used an unexpected ASN.1 tag.
    UnexpectedTag {
        /// Required tag.
        expected: Tag,
        /// Received tag.
        actual: Tag,
    },
    /// Required normal-mode field is missing.
    MissingField(&'static str),
    /// Normal mode (`1`) was not selected.
    UnsupportedMode(i64),
    /// A context identifier is outside the X.226 positive range.
    InvalidContextIdentifier(i64),
    /// A context definition contains no transfer syntax.
    MissingTransferSyntax,
    /// A presentation context result integer is not defined by X.226.
    InvalidContextResult(i64),
    /// An accepted context has no selected transfer syntax.
    AcceptedContextWithoutTransferSyntax,
    /// A provider-abort reason integer is not defined by X.226.
    InvalidAbortReason(i64),
    /// An event identifier is outside the X.226 range.
    InvalidEventIdentifier(i64),
    /// More than one PDV is currently present in fully encoded user data.
    MultiplePresentationDataValues,
    /// Fully encoded user data must contain at least one PDV-list entry.
    EmptyPresentationDataValues,
    /// A BER BIT STRING has an invalid unused-bits prefix or padding.
    InvalidBitString,
    /// A field that may occur once was repeated.
    DuplicateField(&'static str),
    /// A presentation context identifier was repeated in one list.
    DuplicateContextIdentifier(i64),
    /// X.226 presentation selectors contain at least one octet.
    EmptySelector,
    /// A configured decoder resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for PresentationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BerDecode(error) => write!(formatter, "presentation BER error: {error}"),
            Self::BerEncode(error) => write!(formatter, "presentation BER encoding error: {error}"),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    formatter,
                    "unexpected ASN.1 tag {actual:?}, expected {expected:?}"
                )
            }
            Self::MissingField(field) => write!(formatter, "missing presentation field {field}"),
            Self::UnsupportedMode(mode) => {
                write!(formatter, "unsupported presentation mode {mode}")
            }
            Self::InvalidContextIdentifier(identifier) => {
                write!(
                    formatter,
                    "invalid presentation context identifier {identifier}"
                )
            }
            Self::MissingTransferSyntax => {
                formatter.write_str("presentation context has no transfer syntax")
            }
            Self::InvalidContextResult(result) => {
                write!(formatter, "invalid presentation context result {result}")
            }
            Self::AcceptedContextWithoutTransferSyntax => {
                formatter.write_str("accepted presentation context has no transfer syntax")
            }
            Self::InvalidAbortReason(reason) => {
                write!(formatter, "invalid presentation abort reason {reason}")
            }
            Self::InvalidEventIdentifier(identifier) => {
                write!(
                    formatter,
                    "invalid presentation event identifier {identifier}"
                )
            }
            Self::MultiplePresentationDataValues => {
                formatter.write_str("multiple presentation data values are not implemented")
            }
            Self::EmptyPresentationDataValues => {
                formatter.write_str("fully encoded presentation data contains no values")
            }
            Self::InvalidBitString => formatter.write_str("invalid presentation BIT STRING"),
            Self::DuplicateField(field) => {
                write!(formatter, "duplicate presentation field {field}")
            }
            Self::DuplicateContextIdentifier(identifier) => {
                write!(
                    formatter,
                    "duplicate presentation context identifier {identifier}"
                )
            }
            Self::EmptySelector => formatter.write_str("presentation selector is empty"),
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "presentation {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for PresentationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BerDecode(error) => Some(error),
            Self::BerEncode(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BerDecodeError> for PresentationError {
    fn from(error: BerDecodeError) -> Self {
        Self::BerDecode(error)
    }
}

impl From<BerEncodeError> for PresentationError {
    fn from(error: BerEncodeError) -> Self {
        Self::BerEncode(error)
    }
}

fn enforce_limit(
    actual: usize,
    limit: usize,
    resource: &'static str,
) -> Result<(), PresentationError> {
    if actual > limit {
        Err(PresentationError::ResourceLimitExceeded { resource, limit })
    } else {
        Ok(())
    }
}

fn enforce_pdu_limit(input: &[u8], limits: DecodeLimits) -> Result<(), PresentationError> {
    enforce_limit(input.len(), limits.max_pdu_size, "PDU size")
}

fn expect_tag(tlv: Tlv<'_>, expected: Tag) -> Result<Tlv<'_>, PresentationError> {
    if tlv.tag == expected {
        Ok(tlv)
    } else {
        Err(PresentationError::UnexpectedTag {
            expected,
            actual: tlv.tag,
        })
    }
}

#[cfg(feature = "alloc")]
fn encode_user_data(
    data: PresentationData<'_>,
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    borrowed::append(output, |writer| borrowed::encode_single(data, writer))
}

/// Encodes one or more PDV-list entries as fully encoded X.226 user data.
///
/// The output remains unchanged on failure.
///
/// # Errors
///
/// Returns [`PresentationError`] for an empty list, invalid context/OID, or invalid BIT STRING.
#[cfg(feature = "alloc")]
pub fn encode_fully_encoded_data(
    values: &[PresentationDataValue<'_>],
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    borrowed::append(output, |writer| {
        borrowed::encode_values(
            values.iter().map(|value| BorrowedPresentationDataValue {
                transfer_syntax: value
                    .transfer_syntax
                    .as_ref()
                    .map(ObjectIdentifier::as_borrowed),
                context_identifier: value.context_identifier,
                value: value.value,
            }),
            writer,
        )
    })
}

/// Encodes X.226 simply encoded user data.
#[cfg(feature = "alloc")]
pub fn encode_simply_encoded_data(data: &[u8], output: &mut Vec<u8>) {
    encode_tlv(SIMPLY_ENCODED_DATA, data, output);
}

/// Decodes one X.226 simply encoded user-data value.
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER, a wrong tag, or trailing input.
pub fn decode_simply_encoded_data(input: &[u8]) -> Result<&[u8], PresentationError> {
    decode_simply_encoded_data_with_limits(input, DecodeLimits::default())
}

/// Decodes simply encoded user data using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if the input exceeds the limit or is malformed.
pub fn decode_simply_encoded_data_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<&[u8], PresentationError> {
    enforce_pdu_limit(input, limits)?;
    let (data, remainder) = decode_tlv(input)?;
    let data = expect_tag(data, SIMPLY_ENCODED_DATA)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MissingField(
            "single simply encoded presentation value",
        ));
    }
    Ok(data.value)
}

/// Decodes all PDV-list entries from fully encoded X.226 user data.
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER, an empty list, or an invalid PDV.
#[cfg(feature = "alloc")]
pub fn decode_fully_encoded_data(
    input: &[u8],
) -> Result<Vec<PresentationDataValue<'_>>, PresentationError> {
    decode_fully_encoded_data_with_limits(input, DecodeLimits::default())
}

/// Decodes fully encoded user data using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if a configured limit is exceeded or the data is malformed.
#[cfg(feature = "alloc")]
pub fn decode_fully_encoded_data_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<Vec<PresentationDataValue<'_>>, PresentationError> {
    Ok(BorrowedPresentationValues::new(input, limits)?
        .map(|value| PresentationDataValue {
            transfer_syntax: value
                .transfer_syntax
                .map(openiec61850_ber::ObjectIdentifierRef::to_owned),
            context_identifier: value.context_identifier,
            value: value.value,
        })
        .collect())
}

/// Encodes a normal-mode CP-type using canonical BER.
///
/// # Errors
///
/// Returns [`PresentationError`] for invalid context identifiers, empty transfer-syntax lists, or
/// OBJECT IDENTIFIER encoding failures.
#[cfg(feature = "alloc")]
pub fn encode_connect_request(
    request: ConnectRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    let borrowed = BorrowedConnectRequest {
        calling_selector: request.calling_selector,
        called_selector: request.called_selector,
        contexts: BorrowedContexts::from_owned(request.contexts),
        user_data: request.user_data,
    };
    borrowed::append(output, |writer| {
        borrowed_connection::encode_request(borrowed, writer)
    })
}

/// Encodes a normal-mode CPA-type using canonical BER.
///
/// # Errors
///
/// Returns [`PresentationError`] when an accepted context lacks a selected transfer syntax or an
/// OBJECT IDENTIFIER cannot be encoded.
#[cfg(feature = "alloc")]
pub fn encode_connect_accept(
    accept: ConnectAccept<'_>,
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    let borrowed = BorrowedConnectAccept {
        responding_selector: accept.responding_selector,
        context_results: BorrowedContextResults::from_owned(accept.context_results),
        user_data: accept.user_data,
    };
    borrowed::append(output, |writer| {
        borrowed_connection::encode_accept(borrowed, writer)
    })
}

fn decode_mode(tlv: Tlv<'_>) -> Result<(), PresentationError> {
    let tlv = expect_tag(tlv, MODE_SELECTOR)?;
    let (mode, remainder) = decode_tlv(tlv.value)?;
    let mode = expect_tag(mode, MODE_VALUE)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MissingField("single mode-value"));
    }
    let value = decode_i64(mode.value)?;
    if value != 1 {
        return Err(PresentationError::UnsupportedMode(value));
    }
    Ok(())
}

fn decode_user_data(input: &[u8]) -> Result<PresentationData<'_>, PresentationError> {
    let (pdv, remainder) = decode_tlv(input)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MultiplePresentationDataValues);
    }
    let pdv = expect_tag(pdv, UNIVERSAL_SEQUENCE)?;
    let (identifier, fields) = decode_tlv(pdv.value)?;
    let identifier = decode_i64(expect_tag(identifier, UNIVERSAL_INTEGER)?.value)?;
    if identifier <= 0 {
        return Err(PresentationError::InvalidContextIdentifier(identifier));
    }
    let (value, fields) = decode_tlv(fields)?;
    let value = expect_tag(value, SINGLE_ASN1_TYPE)?;
    if !fields.is_empty() {
        return Err(PresentationError::MissingField("end of PDV-list"));
    }
    Ok(PresentationData {
        context_identifier: identifier,
        single_asn1_type: value.value,
    })
}

/// Encodes fully encoded presentation user data for session data transfer.
///
/// # Errors
///
/// Returns [`PresentationError`] if the context identifier is not positive.
#[cfg(feature = "alloc")]
pub fn encode_presentation_data(
    data: PresentationData<'_>,
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    let mut encoded = Vec::new();
    encode_user_data(data, &mut encoded)?;
    output.extend_from_slice(&encoded);
    Ok(())
}

/// Decodes one fully encoded presentation user-data value used by session data transfer.
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER, trailing data, or unsupported multiple PDVs.
pub fn decode_presentation_data(input: &[u8]) -> Result<PresentationData<'_>, PresentationError> {
    decode_presentation_data_with_limits(input, DecodeLimits::default())
}

/// Decodes one fully encoded single-ASN.1-type value using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if the PDU is oversized or malformed.
pub fn decode_presentation_data_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<PresentationData<'_>, PresentationError> {
    enforce_pdu_limit(input, limits)?;
    let (data, remainder) = decode_tlv(input)?;
    let data = expect_tag(data, FULLY_ENCODED_DATA)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MissingField(
            "single presentation user-data value",
        ));
    }
    decode_user_data(data.value)
}

/// Encodes a normal-mode presentation-user abort (ARU-PPDU).
///
/// # Errors
///
/// Returns [`PresentationError`] for an invalid context identifier or OBJECT IDENTIFIER.
#[cfg(feature = "alloc")]
pub fn encode_user_abort(
    abort: UserAbort<'_>,
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    let borrowed = BorrowedUserAbort {
        contexts: BorrowedContextMappings::from_owned(abort.contexts),
        user_data: abort.user_data,
    };
    borrowed::append(output, |writer| {
        borrowed_abort::encode_abort(borrowed, writer)
    })
}

/// Decodes a normal-mode presentation-user abort (ARU-PPDU).
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER or an unexpected field.
#[cfg(feature = "alloc")]
pub fn decode_user_abort(input: &[u8]) -> Result<DecodedUserAbort<'_>, PresentationError> {
    decode_user_abort_with_limits(input, DecodeLimits::default())
}

/// Decodes ARU-PPDU using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if a configured limit is exceeded or ARU is malformed.
#[cfg(feature = "alloc")]
pub fn decode_user_abort_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedUserAbort<'_>, PresentationError> {
    let decoded = decode_user_abort_borrowed(input, limits)?;
    Ok(DecodedUserAbort {
        contexts: decoded
            .contexts
            .iter()
            .map(|context| ContextIdentifierMapping {
                context_identifier: context.context_identifier,
                transfer_syntax: context.transfer_syntax.to_owned(),
            })
            .collect(),
        user_data: decoded.user_data,
    })
}

/// Encodes a presentation-provider abort (ARP-PPDU).
///
/// # Errors
///
/// Returns [`PresentationError`] when the event identifier is outside `0..=32`.
#[cfg(feature = "alloc")]
pub fn encode_provider_abort(
    abort: ProviderAbort,
    output: &mut Vec<u8>,
) -> Result<(), PresentationError> {
    borrowed::append(output, |writer| borrowed::encode_abort(abort, writer))
}

/// Decodes a presentation-provider abort (ARP-PPDU).
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER or undefined reason/event values.
pub fn decode_provider_abort(input: &[u8]) -> Result<ProviderAbort, PresentationError> {
    decode_provider_abort_with_limits(input, DecodeLimits::default())
}

/// Decodes ARP-PPDU using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if the PDU is oversized or malformed.
pub fn decode_provider_abort_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<ProviderAbort, PresentationError> {
    enforce_pdu_limit(input, limits)?;
    let (abort, remainder) = decode_tlv(input)?;
    let abort = expect_tag(abort, UNIVERSAL_SEQUENCE)?;
    if !remainder.is_empty() {
        return Err(PresentationError::MissingField("single ARP-PPDU"));
    }
    let mut result = ProviderAbort::default();
    let mut fields = abort.value;
    while !fields.is_empty() {
        let (field, remainder) = decode_tlv(fields)?;
        match field.tag {
            ABORT_REASON => {
                if result.reason.is_some() {
                    return Err(PresentationError::DuplicateField("abort reason"));
                }
                result.reason = Some(AbortReason::try_from(decode_i64(field.value)?)?);
            }
            EVENT_IDENTIFIER => {
                if result.event_identifier.is_some() {
                    return Err(PresentationError::DuplicateField("event identifier"));
                }
                let identifier = decode_i64(field.value)?;
                if !(0..=32).contains(&identifier) {
                    return Err(PresentationError::InvalidEventIdentifier(identifier));
                }
                result.event_identifier = Some(identifier);
            }
            _ => {
                return Err(PresentationError::UnexpectedTag {
                    expected: UNIVERSAL_SEQUENCE,
                    actual: field.tag,
                });
            }
        }
        fields = remainder;
    }
    Ok(result)
}

/// Decodes the supported normal-mode subset of a CP-type.
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER, non-normal mode, missing fields, or unsupported
/// multiple PDVs.
#[cfg(feature = "alloc")]
pub fn decode_connect_request(
    input: &[u8],
) -> Result<DecodedConnectRequest<'_>, PresentationError> {
    decode_connect_request_with_limits(input, DecodeLimits::default())
}

/// Decodes CP-type using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if a configured limit is exceeded or CP is malformed.
#[cfg(feature = "alloc")]
pub fn decode_connect_request_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedConnectRequest<'_>, PresentationError> {
    let decoded = decode_connect_request_borrowed(input, limits)?;
    Ok(DecodedConnectRequest {
        calling_selector: decoded.calling_selector,
        called_selector: decoded.called_selector,
        user_data: decoded.user_data,
        contexts: decoded
            .contexts
            .iter()
            .map(|context| ContextDefinition {
                identifier: context.identifier,
                abstract_syntax: context.abstract_syntax.to_owned(),
                transfer_syntaxes: context
                    .transfer_syntaxes
                    .iter()
                    .map(openiec61850_ber::ObjectIdentifierRef::to_owned)
                    .collect(),
            })
            .collect(),
    })
}

/// Decodes the supported normal-mode subset of a CPA-type.
///
/// # Errors
///
/// Returns [`PresentationError`] for malformed BER, non-normal mode, invalid result values, or
/// accepted contexts without a transfer syntax.
#[cfg(feature = "alloc")]
pub fn decode_connect_accept(input: &[u8]) -> Result<DecodedConnectAccept<'_>, PresentationError> {
    decode_connect_accept_with_limits(input, DecodeLimits::default())
}

/// Decodes CPA-type using explicit resource limits.
///
/// # Errors
///
/// Returns [`PresentationError`] if a configured limit is exceeded or CPA is malformed.
#[cfg(feature = "alloc")]
pub fn decode_connect_accept_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedConnectAccept<'_>, PresentationError> {
    let decoded = decode_connect_accept_borrowed(input, limits)?;
    Ok(DecodedConnectAccept {
        responding_selector: decoded.responding_selector,
        user_data: decoded.user_data,
        context_results: decoded
            .context_results
            .iter()
            .map(|result| ContextResult {
                result: result.result,
                transfer_syntax: result
                    .transfer_syntax
                    .map(openiec61850_ber::ObjectIdentifierRef::to_owned),
                provider_reason: result.provider_reason,
            })
            .collect(),
    })
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("valid test OID")
    }

    #[test]
    fn round_trips_normal_mode_cp_with_mms_context() {
        let contexts = [ContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: vec![oid(&[2, 1, 1])],
        }];
        let request = ConnectRequest {
            calling_selector: Some(&[0, 0, 0, 1]),
            called_selector: Some(&[0, 0, 0, 1]),
            contexts: &contexts,
            user_data: Some(PresentationData {
                context_identifier: 3,
                single_asn1_type: &[0x60, 0],
            }),
        };
        let mut encoded = Vec::new();
        encode_connect_request(request, &mut encoded).expect("CP must encode");

        let decoded = decode_connect_request(&encoded).expect("CP must decode");
        assert_eq!(decoded.calling_selector, request.calling_selector);
        assert_eq!(decoded.called_selector, request.called_selector);
        assert_eq!(decoded.contexts, contexts);
        assert_eq!(decoded.user_data, request.user_data);
    }

    #[test]
    fn rejects_non_normal_mode() {
        let encoded = [0x31, 5, 0xa0, 3, 0x80, 1, 0];
        assert_eq!(
            decode_connect_request(&encoded),
            Err(PresentationError::UnsupportedMode(0))
        );
    }

    #[test]
    fn rejects_context_without_transfer_syntax_atomically() {
        let contexts = [ContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: Vec::new(),
        }];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_connect_request(
                ConnectRequest {
                    calling_selector: None,
                    called_selector: None,
                    contexts: &contexts,
                    user_data: None,
                },
                &mut output,
            ),
            Err(PresentationError::MissingTransferSyntax)
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_accept_with_context_result() {
        let results = [ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(oid(&[2, 1, 1])),
            provider_reason: None,
        }];
        let accept = ConnectAccept {
            responding_selector: Some(&[0, 0, 0, 1]),
            context_results: &results,
            user_data: Some(PresentationData {
                context_identifier: 3,
                single_asn1_type: &[0x61, 0],
            }),
        };
        let mut encoded = Vec::new();
        encode_connect_accept(accept, &mut encoded).expect("CPA must encode");

        let decoded = decode_connect_accept(&encoded).expect("CPA must decode");
        assert_eq!(decoded.responding_selector, accept.responding_selector);
        assert_eq!(decoded.context_results, results);
        assert_eq!(decoded.user_data, accept.user_data);
    }

    #[test]
    fn rejects_accepted_context_without_transfer_syntax_atomically() {
        let results = [ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: None,
            provider_reason: None,
        }];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_connect_accept(
                ConnectAccept {
                    responding_selector: None,
                    context_results: &results,
                    user_data: None,
                },
                &mut output,
            ),
            Err(PresentationError::AcceptedContextWithoutTransferSyntax)
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_presentation_data_transfer() {
        let data = PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0xa0, 3, 2, 1, 7],
        };
        let mut encoded = Vec::new();
        encode_presentation_data(data, &mut encoded).expect("data must encode");
        assert_eq!(decode_presentation_data(&encoded), Ok(data));
    }

    #[test]
    fn round_trips_user_abort() {
        let contexts = [ContextIdentifierMapping {
            context_identifier: 3,
            transfer_syntax: oid(&[2, 1, 1]),
        }];
        let abort = UserAbort {
            contexts: &contexts,
            user_data: Some(PresentationData {
                context_identifier: 3,
                single_asn1_type: &[0x64, 0],
            }),
        };
        let mut encoded = Vec::new();
        encode_user_abort(abort, &mut encoded).expect("ARU must encode");
        let decoded = decode_user_abort(&encoded).expect("ARU must decode");
        assert_eq!(decoded.contexts, contexts);
        assert_eq!(decoded.user_data, abort.user_data);
    }

    #[test]
    fn round_trips_provider_abort() {
        let abort = ProviderAbort {
            reason: Some(AbortReason::UnexpectedPpdu),
            event_identifier: Some(7),
        };
        let mut encoded = Vec::new();
        encode_provider_abort(abort, &mut encoded).expect("ARP must encode");
        assert_eq!(decode_provider_abort(&encoded), Ok(abort));
    }

    #[test]
    fn rejects_invalid_event_identifier_atomically() {
        let mut output = vec![0xaa];
        assert_eq!(
            encode_provider_abort(
                ProviderAbort {
                    reason: None,
                    event_identifier: Some(33),
                },
                &mut output,
            ),
            Err(PresentationError::InvalidEventIdentifier(33))
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_multiple_presentation_data_values() {
        let values = [
            PresentationDataValue {
                transfer_syntax: Some(oid(&[2, 1, 1])),
                context_identifier: 1,
                value: PresentationValue::SingleAsn1Type(&[2, 1, 42]),
            },
            PresentationDataValue {
                transfer_syntax: None,
                context_identifier: 3,
                value: PresentationValue::OctetAligned(&[0xde, 0xad]),
            },
            PresentationDataValue {
                transfer_syntax: None,
                context_identifier: 5,
                value: PresentationValue::Arbitrary {
                    unused_bits: 3,
                    bytes: &[0b1010_1000],
                },
            },
        ];
        let mut encoded = Vec::new();
        encode_fully_encoded_data(&values, &mut encoded).expect("PDVs must encode");
        assert_eq!(decode_fully_encoded_data(&encoded), Ok(values.to_vec()));
    }

    #[test]
    fn rejects_invalid_bit_padding_atomically() {
        let values = [PresentationDataValue {
            transfer_syntax: None,
            context_identifier: 1,
            value: PresentationValue::Arbitrary {
                unused_bits: 3,
                bytes: &[0b1010_1011],
            },
        }];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_fully_encoded_data(&values, &mut output),
            Err(PresentationError::InvalidBitString)
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_simply_encoded_data() {
        let mut encoded = Vec::new();
        encode_simply_encoded_data(&[0xde, 0xad, 0xbe, 0xef], &mut encoded);
        assert_eq!(
            decode_simply_encoded_data(&encoded),
            Ok(&[0xde, 0xad, 0xbe, 0xef][..])
        );
    }

    #[test]
    fn rejects_duplicate_context_identifiers_atomically() {
        let contexts = [context_definition(3), context_definition(3)];
        let mut output = vec![0xaa];
        assert_eq!(
            encode_connect_request(
                ConnectRequest {
                    calling_selector: None,
                    called_selector: None,
                    contexts: &contexts,
                    user_data: None,
                },
                &mut output,
            ),
            Err(PresentationError::DuplicateContextIdentifier(3))
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn rejects_empty_selector_atomically() {
        let mut output = vec![0xaa];
        assert_eq!(
            encode_connect_request(
                ConnectRequest {
                    calling_selector: Some(&[]),
                    called_selector: None,
                    contexts: &[],
                    user_data: None,
                },
                &mut output,
            ),
            Err(PresentationError::EmptySelector)
        );
        assert_eq!(output, [0xaa]);
    }

    fn context_definition(identifier: i64) -> ContextDefinition {
        ContextDefinition {
            identifier,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: vec![oid(&[2, 1, 1])],
        }
    }

    #[test]
    fn enforces_pdu_size_limit_before_decoding() {
        let mut encoded = Vec::new();
        encode_simply_encoded_data(&[1, 2, 3], &mut encoded);
        let limits = DecodeLimits {
            max_pdu_size: encoded.len() - 1,
            ..DecodeLimits::default()
        };
        assert_eq!(
            decode_simply_encoded_data_with_limits(&encoded, limits),
            Err(PresentationError::ResourceLimitExceeded {
                resource: "PDU size",
                limit: encoded.len() - 1,
            })
        );
    }

    #[test]
    fn enforces_context_and_transfer_syntax_limits() {
        let contexts = [ContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: vec![oid(&[2, 1, 1]), oid(&[1, 2, 3])],
        }];
        let mut encoded = Vec::new();
        encode_connect_request(
            ConnectRequest {
                calling_selector: None,
                called_selector: None,
                contexts: &contexts,
                user_data: None,
            },
            &mut encoded,
        )
        .expect("CP must encode");

        let no_contexts = DecodeLimits {
            max_contexts: 0,
            ..DecodeLimits::default()
        };
        assert!(matches!(
            decode_connect_request_with_limits(&encoded, no_contexts),
            Err(PresentationError::ResourceLimitExceeded {
                resource: "context count",
                ..
            })
        ));
        let one_syntax = DecodeLimits {
            max_transfer_syntaxes_per_context: 1,
            ..DecodeLimits::default()
        };
        assert!(matches!(
            decode_connect_request_with_limits(&encoded, one_syntax),
            Err(PresentationError::ResourceLimitExceeded {
                resource: "transfer syntax count",
                ..
            })
        ));
    }

    #[test]
    fn enforces_pdv_count_limit() {
        let values = [
            PresentationDataValue {
                transfer_syntax: None,
                context_identifier: 1,
                value: PresentationValue::OctetAligned(&[1]),
            },
            PresentationDataValue {
                transfer_syntax: None,
                context_identifier: 3,
                value: PresentationValue::OctetAligned(&[2]),
            },
        ];
        let mut encoded = Vec::new();
        encode_fully_encoded_data(&values, &mut encoded).expect("PDVs must encode");
        let limits = DecodeLimits {
            max_pdvs: 1,
            ..DecodeLimits::default()
        };
        assert!(matches!(
            decode_fully_encoded_data_with_limits(&encoded, limits),
            Err(PresentationError::ResourceLimitExceeded {
                resource: "PDV count",
                limit: 1,
            })
        ));
    }
}
