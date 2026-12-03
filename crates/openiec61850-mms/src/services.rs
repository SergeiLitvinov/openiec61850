//! Initial confirmed MMS service codecs.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_ber::{
    Class, DecodeError as BerDecodeError, SliceEncodeError, Tag, decode_i64, decode_tlv,
};

use crate::BitString;
use crate::confirmed::{
    ConfirmedError, ConfirmedPdu, decode_confirmed_request, decode_confirmed_response,
};

const VISIBLE_STRING: Tag = Tag::new(Class::Universal, false, 26);
const STATUS_REQUEST: Tag = Tag::new(Class::ContextSpecific, false, 0);
const STATUS_RESPONSE: Tag = Tag::new(Class::ContextSpecific, true, 0);
const GET_NAME_LIST: Tag = Tag::new(Class::ContextSpecific, true, 1);
const LOGICAL_STATUS: Tag = Tag::new(Class::ContextSpecific, false, 0);
const PHYSICAL_STATUS: Tag = Tag::new(Class::ContextSpecific, false, 1);
const LOCAL_DETAIL: Tag = Tag::new(Class::ContextSpecific, false, 2);
const OBJECT_CLASS: Tag = Tag::new(Class::ContextSpecific, true, 0);
const BASIC_OBJECT_CLASS: Tag = Tag::new(Class::ContextSpecific, false, 0);
const OBJECT_SCOPE: Tag = Tag::new(Class::ContextSpecific, true, 1);
const VMD_SPECIFIC: Tag = Tag::new(Class::ContextSpecific, false, 0);
const DOMAIN_SPECIFIC: Tag = Tag::new(Class::ContextSpecific, false, 1);
const AA_SPECIFIC: Tag = Tag::new(Class::ContextSpecific, false, 2);
const CONTINUE_AFTER: Tag = Tag::new(Class::ContextSpecific, false, 2);
const IDENTIFIER_LIST: Tag = Tag::new(Class::ContextSpecific, true, 0);
const MORE_FOLLOWS: Tag = Tag::new(Class::ContextSpecific, false, 1);

/// Logical state reported by the VMD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum LogicalStatus {
    /// State changes are permitted.
    StateChangesAllowed = 0,
    /// State changes are not permitted.
    NoStateChangesAllowed = 1,
    /// Only limited services are permitted.
    LimitedServicesPermitted = 2,
    /// Support services are permitted.
    SupportServicesAllowed = 3,
}

/// Physical state reported by the VMD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum PhysicalStatus {
    /// Device is operational.
    Operational = 0,
    /// Device is partially operational.
    PartiallyOperational = 1,
    /// Device is inoperable.
    Inoperable = 2,
    /// Device needs commissioning.
    NeedsCommissioning = 3,
}

/// Decoded Status response.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct StatusResponse<'a> {
    /// Logical VMD status.
    pub logical: LogicalStatus,
    /// Physical VMD status.
    pub physical: PhysicalStatus,
    /// Optional local-detail BIT STRING.
    pub local_detail: Option<BitString<'a>>,
}

impl fmt::Debug for StatusResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusResponse")
            .field("logical", &self.logical)
            .field("physical", &self.physical)
            .field("has_local_detail", &self.local_detail.is_some())
            .finish_non_exhaustive()
    }
}

/// Basic MMS object class used by GetNameList.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum ObjectClass {
    /// Named variable.
    NamedVariable = 0,
    /// Scattered access.
    ScatteredAccess = 1,
    /// Named variable list.
    NamedVariableList = 2,
    /// Named type.
    NamedType = 3,
    /// Semaphore.
    Semaphore = 4,
    /// Event condition.
    EventCondition = 5,
    /// Event action.
    EventAction = 6,
    /// Event enrollment.
    EventEnrollment = 7,
    /// Journal.
    Journal = 8,
    /// Domain.
    Domain = 9,
    /// Program invocation.
    ProgramInvocation = 10,
    /// Operator station.
    OperatorStation = 11,
    /// Data exchange.
    DataExchange = 12,
    /// Access control list.
    AccessControlList = 13,
}

/// Object scope used by GetNameList.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ObjectScope<'a> {
    /// Objects belonging to the VMD.
    VmdSpecific,
    /// Objects belonging to a named domain.
    DomainSpecific(&'a [u8]),
    /// Objects belonging to the current application association.
    AssociationSpecific,
}

impl fmt::Debug for ObjectScope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::VmdSpecific => "VmdSpecific",
            Self::DomainSpecific(_) => "DomainSpecific(..)",
            Self::AssociationSpecific => "AssociationSpecific",
        })
    }
}

/// GetNameList request parameters.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct GetNameListRequest<'a> {
    /// Requested object class.
    pub object_class: ObjectClass,
    /// Requested object scope.
    pub object_scope: ObjectScope<'a>,
    /// Optional last identifier from the previous page.
    pub continue_after: Option<&'a [u8]>,
}

impl fmt::Debug for GetNameListRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetNameListRequest")
            .field("object_class", &self.object_class)
            .field("object_scope", &self.object_scope)
            .field("has_continue_after", &self.continue_after.is_some())
            .finish_non_exhaustive()
    }
}

/// GetNameList response page.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct GetNameListResponse<'a> {
    /// Returned identifiers.
    pub identifiers: Vec<&'a [u8]>,
    /// Whether another page follows; defaults to true on the wire.
    pub more_follows: bool,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for GetNameListResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetNameListResponse")
            .field("count", &self.identifiers.len())
            .field("more_follows", &self.more_follows)
            .finish_non_exhaustive()
    }
}

/// Resource limits for GetNameList decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameListLimits {
    /// Maximum identifiers accepted in one response page.
    pub max_identifiers: usize,
    /// Maximum octets accepted in one identifier.
    pub max_identifier_length: usize,
}

impl Default for NameListLimits {
    fn default() -> Self {
        Self {
            max_identifiers: 1024,
            max_identifier_length: 256,
        }
    }
}

/// Initial MMS service codec error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceError {
    /// Confirmed PDU framing failed.
    Confirmed(ConfirmedError),
    /// Encoded size overflow or exact caller output capacity failure.
    BerSlice(SliceEncodeError),
    /// Nested BER decoding failed.
    Ber(BerDecodeError),
    /// Required tag does not match.
    UnexpectedTag {
        /// Required tag.
        expected: Tag,
        /// Received tag.
        actual: Tag,
    },
    /// Required field is missing or trailing data is present.
    MissingField(&'static str),
    /// Enum integer is not defined by the implemented subset.
    InvalidEnum(i64),
    /// BOOLEAN does not use strict BER false/true contents.
    InvalidBoolean,
    /// Identifier is outside the supported VisibleString subset.
    InvalidIdentifier,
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

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Confirmed(error) => error.fmt(formatter),
            Self::Ber(error) => error.fmt(formatter),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::UnexpectedTag { expected, actual } => write!(
                formatter,
                "unexpected service tag {actual:?}, expected {expected:?}"
            ),
            Self::MissingField(field) => write!(formatter, "missing service field {field}"),
            Self::InvalidEnum(value) => write!(formatter, "invalid MMS enum value {value}"),
            Self::InvalidBoolean => formatter.write_str("invalid MMS BOOLEAN"),
            Self::InvalidIdentifier => formatter.write_str("invalid MMS Identifier"),
            Self::InvalidBitString => formatter.write_str("invalid MMS BIT STRING"),
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "MMS {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for ServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Confirmed(error) => Some(error),
            Self::Ber(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ConfirmedError> for ServiceError {
    fn from(error: ConfirmedError) -> Self {
        Self::Confirmed(error)
    }
}
impl From<BerDecodeError> for ServiceError {
    fn from(error: BerDecodeError) -> Self {
        Self::Ber(error)
    }
}

fn decode_integer(input: &[u8], tag: Tag) -> Result<i64, ServiceError> {
    let (value, remainder) = decode_tlv(input)?;
    if value.tag != tag {
        return Err(ServiceError::UnexpectedTag {
            expected: tag,
            actual: value.tag,
        });
    }
    if !remainder.is_empty() {
        return Err(ServiceError::MissingField("single integer"));
    }
    Ok(decode_i64(value.value)?)
}

fn validate_identifier(value: &[u8]) -> Result<(), ServiceError> {
    if value.iter().all(|octet| (0x20..=0x7e).contains(octet)) {
        Ok(())
    } else {
        Err(ServiceError::InvalidIdentifier)
    }
}

fn validate_bit_string(value: BitString<'_>) -> Result<(), ServiceError> {
    if value.unused_bits > 7
        || (value.bytes.is_empty() && value.unused_bits != 0)
        || (value.unused_bits != 0
            && value
                .bytes
                .last()
                .is_some_and(|last| last & ((1_u8 << value.unused_bits) - 1) != 0))
    {
        Err(ServiceError::InvalidBitString)
    } else {
        Ok(())
    }
}

fn expect_service(pdu: ConfirmedPdu<'_>, tag: Tag) -> Result<&[u8], ServiceError> {
    let actual = Tag::new(
        Class::ContextSpecific,
        pdu.service.constructed,
        pdu.service.tag_number,
    );
    if actual == tag {
        Ok(pdu.service.contents)
    } else {
        Err(ServiceError::UnexpectedTag {
            expected: tag,
            actual,
        })
    }
}

/// Encodes a Status request.
/// # Panics
/// Panics if the complete appended encoded size overflows addressable memory.
/// This preserves the existing infallible owned signature.
#[cfg(feature = "alloc")]
pub fn encode_status_request(invoke_id: u32, extended_derivation: bool, output: &mut Vec<u8>) {
    crate::writer::append(output, |writer| {
        borrowed::encode_status_request(invoke_id, extended_derivation, writer)
    })
    .expect("Status request encoded size");
}

/// Decodes a Status request.
///
/// # Errors
///
/// Returns [`ServiceError`] for malformed service or BOOLEAN contents.
pub fn decode_status_request(input: &[u8]) -> Result<(u32, bool), ServiceError> {
    let pdu = decode_confirmed_request(input)?;
    let contents = expect_service(pdu, STATUS_REQUEST)?;
    // BER accepts every nonzero TRUE octet (ITU-T X.690 8.2.2); 0xff-only is CER/DER.
    let value =
        openiec61850_ber::decode_bool(contents).map_err(|_| ServiceError::InvalidBoolean)?;
    Ok((pdu.invoke_id, value))
}

/// Encodes a Status response atomically.
///
/// # Errors
///
/// Returns [`ServiceError`] if local-detail is not a valid BIT STRING.
#[cfg(feature = "alloc")]
pub fn encode_status_response(
    invoke_id: u32,
    response: StatusResponse<'_>,
    output: &mut Vec<u8>,
) -> Result<(), ServiceError> {
    crate::writer::append(output, |writer| {
        borrowed::encode_status_response(invoke_id, response, writer)
    })
}

/// Decodes a Status response.
///
/// # Errors
///
/// Returns [`ServiceError`] for malformed fields or undefined status values.
pub fn decode_status_response(input: &[u8]) -> Result<(u32, StatusResponse<'_>), ServiceError> {
    let pdu = decode_confirmed_response(input)?;
    let contents = expect_service(pdu, STATUS_RESPONSE)?;
    let (logical, fields) = decode_tlv(contents)?;
    let logical_value = decode_i64(if logical.tag == LOGICAL_STATUS {
        logical.value
    } else {
        return Err(ServiceError::UnexpectedTag {
            expected: LOGICAL_STATUS,
            actual: logical.tag,
        });
    })?;
    let logical = match logical_value {
        0 => LogicalStatus::StateChangesAllowed,
        1 => LogicalStatus::NoStateChangesAllowed,
        2 => LogicalStatus::LimitedServicesPermitted,
        3 => LogicalStatus::SupportServicesAllowed,
        _ => return Err(ServiceError::InvalidEnum(logical_value)),
    };
    let (physical, fields) = decode_tlv(fields)?;
    let physical_value = decode_i64(if physical.tag == PHYSICAL_STATUS {
        physical.value
    } else {
        return Err(ServiceError::UnexpectedTag {
            expected: PHYSICAL_STATUS,
            actual: physical.tag,
        });
    })?;
    let physical = match physical_value {
        0 => PhysicalStatus::Operational,
        1 => PhysicalStatus::PartiallyOperational,
        2 => PhysicalStatus::Inoperable,
        3 => PhysicalStatus::NeedsCommissioning,
        _ => return Err(ServiceError::InvalidEnum(physical_value)),
    };
    let local_detail = if fields.is_empty() {
        None
    } else {
        let (detail, remainder) = decode_tlv(fields)?;
        if detail.tag != LOCAL_DETAIL {
            return Err(ServiceError::UnexpectedTag {
                expected: LOCAL_DETAIL,
                actual: detail.tag,
            });
        }
        if !remainder.is_empty() {
            return Err(ServiceError::MissingField("end of Status response"));
        }
        let (&unused_bits, bytes) = detail
            .value
            .split_first()
            .ok_or(ServiceError::InvalidBitString)?;
        let value = BitString { unused_bits, bytes };
        validate_bit_string(value)?;
        Some(value)
    };
    Ok((
        pdu.invoke_id,
        StatusResponse {
            logical,
            physical,
            local_detail,
        },
    ))
}

/// Encodes a GetNameList request atomically.
///
/// # Errors
///
/// Returns [`ServiceError`] for invalid domain or continuation identifiers.
#[cfg(feature = "alloc")]
pub fn encode_get_name_list_request(
    invoke_id: u32,
    request: GetNameListRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), ServiceError> {
    encode_bounded_get_name_list_request(invoke_id, request, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_get_name_list_request(
    invoke_id: u32,
    request: GetNameListRequest<'_>,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), ServiceError> {
    crate::writer::append_bounded(output, maximum, |writer| {
        borrowed::encode_name_request(invoke_id, request, writer)
    })
}

/// Decodes a GetNameList request.
///
/// # Errors
///
/// Returns [`ServiceError`] for malformed object class, scope, or continuation identifier.
pub fn decode_get_name_list_request(
    input: &[u8],
) -> Result<(u32, GetNameListRequest<'_>), ServiceError> {
    let pdu = decode_confirmed_request(input)?;
    let contents = expect_service(pdu, GET_NAME_LIST)?;
    let (class, fields) = decode_tlv(contents)?;
    if class.tag != OBJECT_CLASS {
        return Err(ServiceError::UnexpectedTag {
            expected: OBJECT_CLASS,
            actual: class.tag,
        });
    }
    let class_value = decode_integer(class.value, BASIC_OBJECT_CLASS)?;
    let object_class = match class_value {
        0 => ObjectClass::NamedVariable,
        1 => ObjectClass::ScatteredAccess,
        2 => ObjectClass::NamedVariableList,
        3 => ObjectClass::NamedType,
        4 => ObjectClass::Semaphore,
        5 => ObjectClass::EventCondition,
        6 => ObjectClass::EventAction,
        7 => ObjectClass::EventEnrollment,
        8 => ObjectClass::Journal,
        9 => ObjectClass::Domain,
        10 => ObjectClass::ProgramInvocation,
        11 => ObjectClass::OperatorStation,
        12 => ObjectClass::DataExchange,
        13 => ObjectClass::AccessControlList,
        _ => return Err(ServiceError::InvalidEnum(class_value)),
    };
    let (scope, fields) = decode_tlv(fields)?;
    if scope.tag != OBJECT_SCOPE {
        return Err(ServiceError::UnexpectedTag {
            expected: OBJECT_SCOPE,
            actual: scope.tag,
        });
    }
    let (scope_value, scope_remainder) = decode_tlv(scope.value)?;
    if !scope_remainder.is_empty() {
        return Err(ServiceError::MissingField("single object scope"));
    }
    let object_scope = match scope_value.tag {
        VMD_SPECIFIC if scope_value.value.is_empty() => ObjectScope::VmdSpecific,
        DOMAIN_SPECIFIC => {
            validate_identifier(scope_value.value)?;
            ObjectScope::DomainSpecific(scope_value.value)
        }
        AA_SPECIFIC if scope_value.value.is_empty() => ObjectScope::AssociationSpecific,
        _ => {
            return Err(ServiceError::UnexpectedTag {
                expected: VMD_SPECIFIC,
                actual: scope_value.tag,
            });
        }
    };
    let continue_after = if fields.is_empty() {
        None
    } else {
        let (identifier, remainder) = decode_tlv(fields)?;
        if identifier.tag != CONTINUE_AFTER {
            return Err(ServiceError::UnexpectedTag {
                expected: CONTINUE_AFTER,
                actual: identifier.tag,
            });
        }
        if !remainder.is_empty() {
            return Err(ServiceError::MissingField("end of GetNameList request"));
        }
        validate_identifier(identifier.value)?;
        Some(identifier.value)
    };
    Ok((
        pdu.invoke_id,
        GetNameListRequest {
            object_class,
            object_scope,
            continue_after,
        },
    ))
}

/// Encodes a GetNameList response atomically.
///
/// # Errors
///
/// Returns [`ServiceError`] if an identifier is invalid.
#[cfg(feature = "alloc")]
pub fn encode_get_name_list_response(
    invoke_id: u32,
    identifiers: &[&[u8]],
    more_follows: bool,
    output: &mut Vec<u8>,
) -> Result<(), ServiceError> {
    crate::writer::append(output, |writer| {
        borrowed::encode_name_response(invoke_id, identifiers, more_follows, writer)
    })
}

/// Decodes a GetNameList response using default limits.
///
/// # Errors
///
/// Returns [`ServiceError`] for malformed identifiers or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_get_name_list_response(
    input: &[u8],
) -> Result<(u32, GetNameListResponse<'_>), ServiceError> {
    decode_get_name_list_response_with_limits(input, NameListLimits::default())
}

/// Decodes a GetNameList response using explicit limits.
///
/// # Errors
///
/// Returns [`ServiceError`] for malformed identifiers or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_get_name_list_response_with_limits(
    input: &[u8],
    limits: NameListLimits,
) -> Result<(u32, GetNameListResponse<'_>), ServiceError> {
    let (id, page) = decode_get_name_list_response_borrowed_with_limits(input, limits)?;
    Ok((
        id,
        GetNameListResponse {
            identifiers: page.identifiers.iter().collect(),
            more_follows: page.more_follows,
        },
    ))
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn round_trips_status() {
        let mut request = Vec::new();
        encode_status_request(1, true, &mut request);
        assert_eq!(decode_status_request(&request), Ok((1, true)));
        let response = StatusResponse {
            logical: LogicalStatus::StateChangesAllowed,
            physical: PhysicalStatus::Operational,
            local_detail: None,
        };
        let mut encoded = Vec::new();
        encode_status_response(1, response, &mut encoded).expect("Status response encode");
        assert_eq!(decode_status_response(&encoded), Ok((1, response)));
    }

    #[test]
    fn get_domain_names_request_matches_wire_vector() {
        let mut encoded = Vec::new();
        encode_get_name_list_request(
            1,
            GetNameListRequest {
                object_class: ObjectClass::Domain,
                object_scope: ObjectScope::VmdSpecific,
                continue_after: None,
            },
            &mut encoded,
        )
        .expect("GetNameList encode");
        assert_eq!(
            encoded,
            [
                0xa0, 14, 2, 1, 1, 0xa1, 9, 0xa0, 3, 0x80, 1, 9, 0xa1, 2, 0x80, 0
            ]
        );
        assert_eq!(
            decode_get_name_list_request(&encoded)
                .expect("GetNameList decode")
                .1
                .object_class,
            ObjectClass::Domain
        );
    }

    #[test]
    fn round_trips_name_list_page() {
        let names: [&[u8]; 2] = [b"LD0", b"LD1"];
        let mut encoded = Vec::new();
        encode_get_name_list_response(4, &names, false, &mut encoded).expect("name list encode");
        let (_, decoded) = decode_get_name_list_response(&encoded).expect("name list decode");
        assert_eq!(decoded.identifiers, names);
        assert!(!decoded.more_follows);
        let (_, borrowed) = decode_get_name_list_response_borrowed(&encoded).unwrap();
        assert!(borrowed.identifiers.iter().eq(names));
        let raw = crate::confirmed::decode_confirmed_response(&encoded).unwrap();
        let debug = std::format!(
            "{decoded:#?} {borrowed:?} {:?} {raw:?}",
            borrowed.identifiers.iter()
        );
        assert!(debug.contains("count: 2"));
        assert!(debug.contains("remaining: 2"));
        assert!(debug.contains("contents_len:"));
        for field in ["identifiers: [", "input:", "bytes:", "contents:"] {
            assert!(!debug.contains(field), "{debug}");
        }
    }
}

impl From<SliceEncodeError> for ServiceError {
    fn from(error: SliceEncodeError) -> Self {
        Self::BerSlice(error)
    }
}
mod borrowed;
pub use borrowed::{
    BorrowedIdentifierIter, BorrowedIdentifiers, BorrowedNameListResponse,
    decode_get_name_list_response_borrowed, decode_get_name_list_response_borrowed_with_limits,
    encode_get_name_list_request_into, encode_get_name_list_response_into,
    encode_status_request_into, encode_status_response_into, measure_get_name_list_response,
    measure_status_response,
};

mod caller_scan;
pub use caller_scan::{
    CallerNameListScan, CallerNameListScanLimits, CallerNameListScanState, CallerNameListScanUsage,
    CallerNameListSlot,
};

pub(crate) use borrowed::{encode_name_request, encode_name_response, encode_name_response_iter};
