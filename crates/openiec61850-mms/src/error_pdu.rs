//! MMS confirmed-error, reject, and cancel PDU codecs.
//!
//! Standard baseline: ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
mod conclude;
pub use conclude::{ConcludeErrorEncoding, decode_conclude_error};
#[cfg(feature = "alloc")]
pub use conclude::{OwnedServiceError, encode_conclude_error, encode_conclude_error_with_encoding};
mod borrowed;
pub use borrowed::{
    ErrorPduSliceError, encode_cancel_error_into, encode_cancel_request_into,
    encode_cancel_response_into, encode_conclude_error_into,
    encode_conclude_error_with_encoding_into, encode_confirmed_error_into, encode_reject_into,
};
pub(crate) use borrowed::{confirmed_error_size, reject_size};

use core::error::Error;
use core::fmt;

use openiec61850_ber::{
    Class, DecodeError as BerDecodeError, SliceEncodeError, Tag, decode_i64, decode_tlv,
};

const INVOKE_ID: Tag = Tag::new(Class::ContextSpecific, false, 0);
const CONFIRMED_ERROR: Tag = Tag::new(Class::ContextSpecific, true, 2);
const REJECT: Tag = Tag::new(Class::ContextSpecific, true, 4);
const CANCEL_REQUEST: Tag = Tag::new(Class::ContextSpecific, false, 5);
const CANCEL_RESPONSE: Tag = Tag::new(Class::ContextSpecific, false, 6);
const CANCEL_ERROR: Tag = Tag::new(Class::ContextSpecific, true, 7);
const MODIFIER_POSITION: Tag = Tag::new(Class::ContextSpecific, false, 1);
const ERROR_CLASS: Tag = Tag::new(Class::ContextSpecific, true, 0);
const ADDITIONAL_CODE: Tag = Tag::new(Class::ContextSpecific, false, 1);
const ADDITIONAL_DESCRIPTION: Tag = Tag::new(Class::ContextSpecific, false, 2);
const SERVICE_SPECIFIC_INFORMATION: Tag = Tag::new(Class::ContextSpecific, true, 3);
const ORIGINAL_INVOKE_ID: Tag = Tag::new(Class::ContextSpecific, false, 0);

/// Limits for negative MMS PDU decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorPduLimits {
    /// Maximum complete encoded PDU size.
    pub max_pdu_size: usize,
    /// Maximum additional-description length.
    pub max_description_length: usize,
    /// Maximum opaque service-specific information length.
    pub max_service_specific_length: usize,
}

impl Default for ErrorPduLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 1024 * 1024,
            max_description_length: 1024,
            max_service_specific_length: 64 * 1024,
        }
    }
}

/// ISO 9506 `ErrorClass` alternative and its integer value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorClass {
    /// Context-specific CHOICE tag (`0..=12`).
    pub class: u8,
    /// Standard-defined error value within the selected class.
    pub value: i64,
}

/// Borrowed MMS `ServiceError`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServiceError<'a> {
    /// Mandatory error class and value.
    pub error_class: ErrorClass,
    /// Optional implementation-specific numeric code.
    pub additional_code: Option<i64>,
    /// Optional VisibleString description, retained as wire octets.
    pub additional_description: Option<&'a [u8]>,
    /// Optional encoded contents of service-specific information `[3]`.
    pub service_specific_information: Option<&'a [u8]>,
}

impl ServiceError<'_> {
    pub(crate) fn debug_fields(&self, debug: &mut fmt::DebugStruct<'_, '_>) {
        debug
            .field("error_class", &self.error_class)
            .field("additional_code", &self.additional_code)
            .field(
                "additional_description",
                &self.additional_description.map(|_| "[REDACTED]"),
            )
            .field(
                "service_specific_information",
                &self.service_specific_information.map(|_| "[REDACTED]"),
            );
    }
}

impl fmt::Debug for ServiceError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("ServiceError");
        self.debug_fields(&mut debug);
        debug.finish()
    }
}

/// Confirmed-ErrorPDU or Cancel-ErrorPDU fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedErrorPdu<'a> {
    /// Invocation identifier correlated with the failed request.
    pub invoke_id: u32,
    /// Optional position of the failed modifier (Confirmed-ErrorPDU only).
    pub modifier_position: Option<u32>,
    /// Service error details.
    pub service_error: ServiceError<'a>,
}

/// Reject reason CHOICE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RejectReason {
    /// Reject reason alternative (`1..=11`).
    pub pdu_type: u8,
    /// Standard-defined reason within the selected alternative.
    pub value: i64,
}

/// MMS RejectPDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RejectPdu {
    /// Invocation identifier, when the rejected PDU carried one.
    pub original_invoke_id: Option<u32>,
    /// Reject category and reason.
    pub reason: RejectReason,
}

/// Confirmed-error, reject, or cancel codec error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ErrorPduError {
    /// BER decoding failed.
    Ber(BerDecodeError),
    /// Encoded size overflow or caller output capacity.
    BerSlice(SliceEncodeError),
    /// A mandatory field used an unexpected tag.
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
    /// An unsigned field was negative or wider than 32 bits.
    InvalidUnsigned(i64),
    /// ErrorClass CHOICE tag is outside `0..=12`.
    InvalidErrorClass(u32),
    /// The Conclude error class permits only other (0) or further-communication-required (1).
    InvalidConcludeErrorCode(i64),
    /// Reject reason CHOICE tag is outside `1..=11`.
    InvalidRejectReason(u32),
    /// Cancel-ErrorPDU cannot carry a modifier position.
    UnexpectedModifierPosition,
    /// VisibleString contains unsupported octets.
    InvalidVisibleString,
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for ErrorPduError {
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
            Self::MissingField(field) => write!(formatter, "missing MMS error-PDU field {field}"),
            Self::DuplicateField(field) => {
                write!(formatter, "duplicate MMS error-PDU field {field}")
            }
            Self::InvalidUnsigned(value) => write!(formatter, "invalid unsigned MMS value {value}"),
            Self::InvalidConcludeErrorCode(value) => {
                write!(formatter, "invalid Conclude error code {value}")
            }
            Self::InvalidErrorClass(value) => write!(formatter, "invalid MMS error class {value}"),
            Self::InvalidRejectReason(value) => {
                write!(formatter, "invalid MMS reject-reason alternative {value}")
            }
            Self::InvalidVisibleString => formatter.write_str("invalid MMS VisibleString"),
            Self::UnexpectedModifierPosition => {
                formatter.write_str("Cancel-ErrorPDU has no modifier position")
            }
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "MMS {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for ErrorPduError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ber(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BerDecodeError> for ErrorPduError {
    fn from(error: BerDecodeError) -> Self {
        Self::Ber(error)
    }
}

fn context_tag(constructed: bool, number: u32) -> Tag {
    Tag::new(Class::ContextSpecific, constructed, number)
}

fn decode_u32(value: &[u8]) -> Result<u32, ErrorPduError> {
    let value = decode_i64(value)?;
    u32::try_from(value).map_err(|_| ErrorPduError::InvalidUnsigned(value))
}

fn validate_visible_string(value: &[u8]) -> Result<(), ErrorPduError> {
    if value.iter().all(|octet| (0x20..=0x7e).contains(octet)) {
        Ok(())
    } else {
        Err(ErrorPduError::InvalidVisibleString)
    }
}

fn validate_service_error(
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
) -> Result<(), ErrorPduError> {
    if error.error_class.class > 12 {
        return Err(ErrorPduError::InvalidErrorClass(u32::from(
            error.error_class.class,
        )));
    }
    if let Some(description) = error.additional_description {
        if description.len() > limits.max_description_length {
            return Err(ErrorPduError::ResourceLimitExceeded {
                resource: "error description length",
                limit: limits.max_description_length,
            });
        }
        validate_visible_string(description)?;
    }
    if error
        .service_specific_information
        .is_some_and(|value| value.len() > limits.max_service_specific_length)
    {
        return Err(ErrorPduError::ResourceLimitExceeded {
            resource: "service-specific information length",
            limit: limits.max_service_specific_length,
        });
    }
    Ok(())
}

fn decode_service_error(
    input: &[u8],
    tag: Tag,
    limits: ErrorPduLimits,
) -> Result<ServiceError<'_>, ErrorPduError> {
    let (service_error, remainder) = decode_tlv(input)?;
    if service_error.tag != tag {
        return Err(ErrorPduError::UnexpectedTag {
            expected: tag,
            actual: service_error.tag,
        });
    }
    if !remainder.is_empty() {
        return Err(ErrorPduError::MissingField("single service error"));
    }
    let mut error_class = None;
    let mut additional_code = None;
    let mut additional_description = None;
    let mut service_specific_information = None;
    let mut fields = service_error.value;
    while !fields.is_empty() {
        let (field, remainder) = decode_tlv(fields)?;
        match field.tag {
            ERROR_CLASS => {
                if error_class.is_some() {
                    return Err(ErrorPduError::DuplicateField("error class"));
                }
                let (choice, trailing) = decode_tlv(field.value)?;
                if !trailing.is_empty()
                    || choice.tag.class != Class::ContextSpecific
                    || choice.tag.constructed
                {
                    return Err(ErrorPduError::MissingField("single error class"));
                }
                if choice.tag.number > 12 {
                    return Err(ErrorPduError::InvalidErrorClass(choice.tag.number));
                }
                error_class = Some(ErrorClass {
                    class: u8::try_from(choice.tag.number)
                        .map_err(|_| ErrorPduError::InvalidErrorClass(choice.tag.number))?,
                    value: decode_i64(choice.value)?,
                });
            }
            ADDITIONAL_CODE => {
                if additional_code.is_some() {
                    return Err(ErrorPduError::DuplicateField("additional code"));
                }
                additional_code = Some(decode_i64(field.value)?);
            }
            ADDITIONAL_DESCRIPTION => {
                if additional_description.is_some() {
                    return Err(ErrorPduError::DuplicateField("additional description"));
                }
                additional_description = Some(field.value);
            }
            SERVICE_SPECIFIC_INFORMATION => {
                if service_specific_information.is_some() {
                    return Err(ErrorPduError::DuplicateField(
                        "service-specific information",
                    ));
                }
                service_specific_information = Some(field.value);
            }
            _ => {
                return Err(ErrorPduError::UnexpectedTag {
                    expected: ERROR_CLASS,
                    actual: field.tag,
                });
            }
        }
        fields = remainder;
    }
    let error = ServiceError {
        error_class: error_class.ok_or(ErrorPduError::MissingField("error class"))?,
        additional_code,
        additional_description,
        service_specific_information,
    };
    validate_service_error(error, limits)?;
    Ok(error)
}

#[cfg(feature = "alloc")]
fn encode_error_pdu(
    tag: Tag,
    pdu: ConfirmedErrorPdu<'_>,
    limits: ErrorPduLimits,
    output: &mut Vec<u8>,
) -> Result<(), ErrorPduError> {
    crate::writer::append(output, |writer| {
        borrowed::encode_error(tag, pdu, limits, writer)
    })
    .map_err(Into::into)
}

fn decode_error_pdu(
    input: &[u8],
    tag: Tag,
    limits: ErrorPduLimits,
) -> Result<ConfirmedErrorPdu<'_>, ErrorPduError> {
    if input.len() > limits.max_pdu_size {
        return Err(ErrorPduError::ResourceLimitExceeded {
            resource: "error PDU size",
            limit: limits.max_pdu_size,
        });
    }
    let (pdu, remainder) = decode_tlv(input)?;
    if pdu.tag != tag {
        return Err(ErrorPduError::UnexpectedTag {
            expected: tag,
            actual: pdu.tag,
        });
    }
    if !remainder.is_empty() {
        return Err(ErrorPduError::MissingField("single error PDU"));
    }
    let (invoke_id, mut fields) = decode_tlv(pdu.value)?;
    if invoke_id.tag != INVOKE_ID {
        return Err(ErrorPduError::UnexpectedTag {
            expected: INVOKE_ID,
            actual: invoke_id.tag,
        });
    }
    let invoke_id = decode_u32(invoke_id.value)?;
    let mut modifier_position = None;
    if !fields.is_empty() {
        let (field, remainder) = decode_tlv(fields)?;
        if tag == CONFIRMED_ERROR && field.tag == MODIFIER_POSITION {
            modifier_position = Some(decode_u32(field.value)?);
            fields = remainder;
        }
    }
    Ok(ConfirmedErrorPdu {
        invoke_id,
        modifier_position,
        service_error: decode_service_error(
            fields,
            context_tag(true, if tag == CANCEL_ERROR { 1 } else { 2 }),
            limits,
        )?,
    })
}

/// Encodes a Confirmed-ErrorPDU atomically using default limits.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for invalid fields or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_confirmed_error(
    pdu: ConfirmedErrorPdu<'_>,
    output: &mut Vec<u8>,
) -> Result<(), ErrorPduError> {
    encode_error_pdu(CONFIRMED_ERROR, pdu, ErrorPduLimits::default(), output)
}

/// Decodes a Confirmed-ErrorPDU using default limits.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for malformed or oversized input.
pub fn decode_confirmed_error(input: &[u8]) -> Result<ConfirmedErrorPdu<'_>, ErrorPduError> {
    decode_error_pdu(input, CONFIRMED_ERROR, ErrorPduLimits::default())
}

/// Encodes a Cancel-ErrorPDU atomically using default limits.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for invalid fields or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_cancel_error(
    pdu: ConfirmedErrorPdu<'_>,
    output: &mut Vec<u8>,
) -> Result<(), ErrorPduError> {
    encode_error_pdu(CANCEL_ERROR, pdu, ErrorPduLimits::default(), output)
}

/// Decodes a Cancel-ErrorPDU using default limits.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for malformed or oversized input.
pub fn decode_cancel_error(input: &[u8]) -> Result<ConfirmedErrorPdu<'_>, ErrorPduError> {
    decode_error_pdu(input, CANCEL_ERROR, ErrorPduLimits::default())
}

/// Decode Confirmed Error using explicit complete-PDU/description/opaque-information quotas.
/// # Errors
/// Existing malformed-field errors or configured resource limits.
pub fn decode_confirmed_error_with_limits(
    input: &[u8],
    limits: ErrorPduLimits,
) -> Result<ConfirmedErrorPdu<'_>, ErrorPduError> {
    decode_error_pdu(input, CONFIRMED_ERROR, limits)
}
/// Decode Cancel Error using explicit complete-PDU/description/opaque-information quotas.
/// # Errors
/// Existing malformed-field errors or configured resource limits.
pub fn decode_cancel_error_with_limits(
    input: &[u8],
    limits: ErrorPduLimits,
) -> Result<ConfirmedErrorPdu<'_>, ErrorPduError> {
    decode_error_pdu(input, CANCEL_ERROR, limits)
}

#[cfg(feature = "alloc")]
fn encode_cancel(tag: Tag, invoke_id: u32, output: &mut Vec<u8>) {
    crate::writer::append(output, |writer| writer.integer(tag, i64::from(invoke_id)))
        .expect("cancel MMS encoded size overflow");
}

fn decode_cancel(input: &[u8], tag: Tag) -> Result<u32, ErrorPduError> {
    let (pdu, remainder) = decode_tlv(input)?;
    if pdu.tag != tag {
        return Err(ErrorPduError::UnexpectedTag {
            expected: tag,
            actual: pdu.tag,
        });
    }
    if !remainder.is_empty() {
        return Err(ErrorPduError::MissingField("single cancel PDU"));
    }
    decode_u32(pdu.value)
}

/// Encodes a Cancel-RequestPDU.
#[cfg(feature = "alloc")]
pub fn encode_cancel_request(invoke_id: u32, output: &mut Vec<u8>) {
    encode_cancel(CANCEL_REQUEST, invoke_id, output);
}

/// Decodes a Cancel-RequestPDU.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for malformed input or an invalid invocation identifier.
pub fn decode_cancel_request(input: &[u8]) -> Result<u32, ErrorPduError> {
    decode_cancel(input, CANCEL_REQUEST)
}

/// Encodes a Cancel-ResponsePDU.
#[cfg(feature = "alloc")]
pub fn encode_cancel_response(invoke_id: u32, output: &mut Vec<u8>) {
    encode_cancel(CANCEL_RESPONSE, invoke_id, output);
}

/// Decodes a Cancel-ResponsePDU.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for malformed input or an invalid invocation identifier.
pub fn decode_cancel_response(input: &[u8]) -> Result<u32, ErrorPduError> {
    decode_cancel(input, CANCEL_RESPONSE)
}

/// Encodes a RejectPDU atomically.
///
/// # Errors
///
/// Returns [`ErrorPduError`] when the reject alternative is outside `1..=11`.
#[cfg(feature = "alloc")]
pub fn encode_reject(pdu: RejectPdu, output: &mut Vec<u8>) -> Result<(), ErrorPduError> {
    crate::writer::append(output, |writer| borrowed::encode_reject(pdu, writer)).map_err(Into::into)
}

/// Decodes a RejectPDU.
///
/// # Errors
///
/// Returns [`ErrorPduError`] for malformed fields or an invalid reject alternative.
pub fn decode_reject(input: &[u8]) -> Result<RejectPdu, ErrorPduError> {
    let (reject, remainder) = decode_tlv(input)?;
    if reject.tag != REJECT {
        return Err(ErrorPduError::UnexpectedTag {
            expected: REJECT,
            actual: reject.tag,
        });
    }
    if !remainder.is_empty() {
        return Err(ErrorPduError::MissingField("single RejectPDU"));
    }
    let (first, fields) = decode_tlv(reject.value)?;
    let (original_invoke_id, reason, trailing) = if first.tag == ORIGINAL_INVOKE_ID {
        let (reason, trailing) = decode_tlv(fields)?;
        (Some(decode_u32(first.value)?), reason, trailing)
    } else {
        (None, first, fields)
    };
    if !trailing.is_empty() {
        return Err(ErrorPduError::MissingField("end of RejectPDU"));
    }
    if reason.tag.class != Class::ContextSpecific || !(1..=11).contains(&reason.tag.number) {
        return Err(ErrorPduError::InvalidRejectReason(reason.tag.number));
    }
    Ok(RejectPdu {
        original_invoke_id,
        reason: RejectReason {
            pdu_type: u8::try_from(reason.tag.number)
                .map_err(|_| ErrorPduError::InvalidRejectReason(reason.tag.number))?,
            value: decode_i64(reason.value)?,
        },
    })
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    fn service_error<'a>() -> ServiceError<'a> {
        ServiceError {
            error_class: ErrorClass { class: 7, value: 3 },
            additional_code: Some(42),
            additional_description: Some(b"denied"),
            service_specific_information: Some(&[0x80, 0x01, 0x01]),
        }
    }

    #[test]
    fn negative_response_debug_preserves_codes_and_redacts_peer_octets() {
        use crate::runner::NegativeResponse;
        let pdu = ConfirmedErrorPdu {
            invoke_id: 7,
            modifier_position: Some(2),
            service_error: service_error(),
        };
        let mut bytes = Vec::new();
        encode_confirmed_error(pdu, &mut bytes).unwrap();
        let decoded = decode_confirmed_error(&bytes).unwrap();
        assert_eq!(decoded, pdu);
        let owned = OwnedServiceError::from(decoded.service_error);
        let negative = NegativeResponse::Service {
            modifier_position: decoded.modifier_position,
            error_class: owned.error_class,
            additional_code: owned.additional_code,
            additional_description: owned.additional_description.clone(),
            service_specific_information: owned.service_specific_information.clone(),
        };
        assert_eq!(
            owned.additional_description.as_deref(),
            Some(b"denied".as_slice())
        );
        for text in [
            alloc::format!("{decoded:?}"),
            alloc::format!("{decoded:#?}"),
            alloc::format!("{owned:?}"),
            alloc::format!("{negative:#?}"),
        ] {
            assert_eq!(text.matches("[REDACTED]").count(), 2);
            assert!(text.contains("42"));
            assert!(!text.contains("100,")); // First description octet.
            assert!(!text.contains("128,")); // First opaque information octet.
        }
    }

    #[test]
    fn round_trips_confirmed_and_cancel_errors() {
        let pdu = ConfirmedErrorPdu {
            invoke_id: 7,
            modifier_position: Some(2),
            service_error: service_error(),
        };
        let mut encoded = Vec::new();
        encode_confirmed_error(pdu, &mut encoded).expect("confirmed error encode");
        assert_eq!(decode_confirmed_error(&encoded), Ok(pdu));

        encoded.clear();
        assert_eq!(
            encode_cancel_error(pdu, &mut encoded),
            Err(ErrorPduError::UnexpectedModifierPosition)
        );
        assert_eq!(encoded, [] as [u8; 0]);
        let pdu = ConfirmedErrorPdu {
            modifier_position: None,
            ..pdu
        };
        encode_cancel_error(pdu, &mut encoded).expect("cancel error encode");
        assert_eq!(decode_cancel_error(&encoded), Ok(pdu));
    }

    #[test]
    fn negative_pdu_implicit_tags_match_fixed_vectors() {
        let pdu = ConfirmedErrorPdu {
            invoke_id: 1,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass { class: 7, value: 3 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        };
        // ISO 9506: invokeID [0], serviceError [2] for confirmed / [1] for cancel.
        let confirmed = [
            0xa2, 0x0a, 0x80, 0x01, 0x01, 0xa2, 0x05, 0xa0, 0x03, 0x87, 0x01, 0x03,
        ];
        let cancel = [
            0xa7, 0x0a, 0x80, 0x01, 0x01, 0xa1, 0x05, 0xa0, 0x03, 0x87, 0x01, 0x03,
        ];
        assert_eq!(decode_confirmed_error(&confirmed), Ok(pdu));
        assert_eq!(decode_cancel_error(&cancel), Ok(pdu));
        let mut encoded = Vec::new();
        encode_confirmed_error(pdu, &mut encoded).unwrap();
        assert_eq!(encoded, confirmed);
        encoded.clear();
        encode_cancel_error(pdu, &mut encoded).unwrap();
        assert_eq!(encoded, cancel);
        let mut invalid = confirmed;
        invalid[2] = 0x02;
        assert!(decode_confirmed_error(&invalid).is_err());
        invalid = confirmed;
        invalid[5] = 0x30;
        assert!(decode_confirmed_error(&invalid).is_err());
    }

    #[test]
    fn cancel_pdus_match_wire_vectors() {
        let mut encoded = Vec::new();
        encode_cancel_request(1, &mut encoded);
        assert_eq!(encoded, [0x85, 0x01, 0x01]);
        assert_eq!(decode_cancel_request(&encoded), Ok(1));

        encoded.clear();
        encode_cancel_response(1, &mut encoded);
        assert_eq!(encoded, [0x86, 0x01, 0x01]);
        assert_eq!(decode_cancel_response(&encoded), Ok(1));
    }

    #[test]
    fn round_trips_reject_with_and_without_invoke_id() {
        for pdu in [
            RejectPdu {
                original_invoke_id: Some(9),
                reason: RejectReason {
                    pdu_type: 1,
                    value: 2,
                },
            },
            RejectPdu {
                original_invoke_id: None,
                reason: RejectReason {
                    pdu_type: 5,
                    value: 1,
                },
            },
        ] {
            let mut encoded = Vec::new();
            encode_reject(pdu, &mut encoded).expect("reject encode");
            assert_eq!(decode_reject(&encoded), Ok(pdu));
        }
    }

    #[test]
    fn rejects_invalid_choice_and_preserves_output() {
        let mut output = vec![0xaa];
        let pdu = ConfirmedErrorPdu {
            invoke_id: 1,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class: 13,
                    value: 0,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        };
        assert_eq!(
            encode_confirmed_error(pdu, &mut output),
            Err(ErrorPduError::InvalidErrorClass(13))
        );
        assert_eq!(output, [0xaa]);
    }
}
