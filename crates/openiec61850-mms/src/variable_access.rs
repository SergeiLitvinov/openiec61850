//! MMS named-variable Read and Write codecs.
//!
//! Standard baseline: ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
pub mod information_report;
pub mod type_description;

use core::error::Error;
use core::fmt;

use openiec61850_ber::{Class, DecodeError as BerDecodeError, SliceEncodeError, Tag, decode_tlv};

use crate::confirmed::decode_confirmed_response;
use crate::confirmed::{ConfirmedError, ConfirmedPdu};
#[cfg(feature = "alloc")]
use crate::data::Data;
use crate::data::{DataError, DataLimits};
use openiec61850_ber::decode_i64;

const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const VISIBLE_STRING: Tag = Tag::new(Class::Universal, false, 26);
const READ: Tag = Tag::new(Class::ContextSpecific, true, 4);
const WRITE: Tag = Tag::new(Class::ContextSpecific, true, 5);
const DEFINE_NAMED_VARIABLE_LIST: Tag = Tag::new(Class::ContextSpecific, true, 11);
const GET_NAMED_VARIABLE_LIST_ATTRIBUTES: Tag = Tag::new(Class::ContextSpecific, true, 12);
const DELETE_NAMED_VARIABLE_LIST: Tag = Tag::new(Class::ContextSpecific, true, 13);
const SPECIFICATION_WITH_RESULT: Tag = Tag::new(Class::ContextSpecific, false, 0);
const LIST_OF_VARIABLE: Tag = Tag::new(Class::ContextSpecific, true, 0);
const VARIABLE_LIST_NAME: Tag = Tag::new(Class::ContextSpecific, true, 1);
const VARIABLE_NAME: Tag = Tag::new(Class::ContextSpecific, true, 0);
const ALTERNATE_ACCESS: Tag = Tag::new(Class::ContextSpecific, true, 5);
const SELECT_ALTERNATE_ACCESS: Tag = Tag::new(Class::ContextSpecific, true, 0);
const NAMED_ALTERNATE_ACCESS: Tag = Tag::new(Class::ContextSpecific, true, 5);
const NAMED_COMPONENT: Tag = Tag::new(Class::ContextSpecific, false, 0);
const ACCESS_COMPONENT: Tag = Tag::new(Class::ContextSpecific, false, 1);
const ACCESS_INDEX: Tag = Tag::new(Class::ContextSpecific, false, 2);
const ACCESS_INDEX_RANGE: Tag = Tag::new(Class::ContextSpecific, true, 3);
const ACCESS_ALL_ELEMENTS: Tag = Tag::new(Class::ContextSpecific, false, 4);
const LOW_INDEX: Tag = Tag::new(Class::ContextSpecific, false, 0);
const NUMBER_OF_ELEMENTS: Tag = Tag::new(Class::ContextSpecific, false, 1);
const VMD_SPECIFIC: Tag = Tag::new(Class::ContextSpecific, false, 0);
const DOMAIN_SPECIFIC: Tag = Tag::new(Class::ContextSpecific, true, 1);
const AA_SPECIFIC: Tag = Tag::new(Class::ContextSpecific, false, 2);
const ACCESS_RESULTS: Tag = Tag::new(Class::ContextSpecific, true, 1);
const DATA_VALUES: Tag = Tag::new(Class::ContextSpecific, true, 0);
const FAILURE: Tag = Tag::new(Class::ContextSpecific, false, 0);
const READ_VARIABLE_ACCESS: Tag = Tag::new(Class::ContextSpecific, true, 1);
const WRITE_SUCCESS: Tag = Tag::new(Class::ContextSpecific, false, 1);
const MMS_DELETABLE: Tag = Tag::new(Class::ContextSpecific, false, 0);
const ATTRIBUTE_VARIABLES: Tag = Tag::new(Class::ContextSpecific, true, 1);
const DEFINE_NAMED_VARIABLE_LIST_RESPONSE: Tag = Tag::new(Class::ContextSpecific, false, 11);
const DELETE_SCOPE: Tag = Tag::new(Class::ContextSpecific, false, 0);
const DELETE_NAMES: Tag = Tag::new(Class::ContextSpecific, true, 1);
const DELETE_DOMAIN: Tag = Tag::new(Class::ContextSpecific, false, 2);
const NUMBER_MATCHED: Tag = Tag::new(Class::ContextSpecific, false, 0);
const NUMBER_DELETED: Tag = Tag::new(Class::ContextSpecific, false, 1);

/// MMS ObjectName subset used by IEC 61850 variable access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectName<'a> {
    /// Name in VMD scope.
    VmdSpecific(&'a [u8]),
    /// Domain and item identifier pair.
    DomainSpecific {
        /// Domain identifier.
        domain_id: &'a [u8],
        /// Item identifier.
        item_id: &'a [u8],
    },
    /// Name in application-association scope.
    AssociationSpecific(&'a [u8]),
}

/// One selection step in a recursive MMS AlternateAccess path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlternateAccessStep<'a> {
    /// Select one named structure component.
    Component(&'a [u8]),
    /// Select one array element by zero-based index.
    Index(u32),
    /// Select a non-empty consecutive range of array elements.
    IndexRange {
        /// First zero-based element index.
        low_index: u32,
        /// Number of selected elements.
        number_of_elements: u32,
    },
    /// Select every element of an array.
    AllElements,
}

/// One member of a multi-member MMS AlternateAccess value.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum AlternateAccessBranch<'a> {
    /// Unnamed selection path.
    Unnamed(Vec<AlternateAccessStep<'a>>),
    /// Named selection path associated with a result component name.
    Named {
        /// Name assigned to this branch.
        component_name: &'a [u8],
        /// Non-empty selection path.
        path: Vec<AlternateAccessStep<'a>>,
    },
}

/// Supported MMS AlternateAccess selections.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum AlternateAccess<'a> {
    /// Select one named structure component.
    Component(&'a [u8]),
    /// Select one array element by zero-based index.
    Index(u32),
    /// Select a non-empty consecutive range of array elements.
    IndexRange {
        /// First zero-based element index.
        low_index: u32,
        /// Number of selected elements.
        number_of_elements: u32,
    },
    /// Select every element of an array while retaining array shape.
    AllElements,
    /// Select a path of two or more nested components or array elements.
    Path(Vec<AlternateAccessStep<'a>>),
    /// Select one or more independently named or unnamed branches.
    Branches(Vec<AlternateAccessBranch<'a>>),
}

/// One named variable with optional first-level alternate access.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct VariableSpecification<'a> {
    /// Named MMS variable.
    pub name: ObjectName<'a>,
    /// Optional array selection.
    pub alternate_access: Option<AlternateAccess<'a>>,
}

/// Supported VariableAccessSpecification alternatives.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum VariableAccess<'a> {
    /// Explicit list of named variables.
    ListOfVariables(Vec<ObjectName<'a>>),
    /// Explicit list whose entries may select an array index or range.
    ListOfVariableSpecifications(Vec<VariableSpecification<'a>>),
    /// Previously defined named variable list.
    VariableListName(ObjectName<'a>),
}

#[cfg(feature = "alloc")]
impl fmt::Debug for VariableAccess<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ListOfVariables(names) => f
                .debug_struct("ListOfVariables")
                .field("count", &names.len())
                .finish_non_exhaustive(),
            Self::ListOfVariableSpecifications(variables) => f
                .debug_struct("ListOfVariableSpecifications")
                .field("count", &variables.len())
                .finish_non_exhaustive(),
            Self::VariableListName(_) => f.write_str("VariableListName(..)"),
        }
    }
}

/// MMS Read request.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct ReadRequest<'a> {
    /// Ask the peer to return the variable access specification.
    pub specification_with_result: bool,
    /// Variables to read.
    pub variables: VariableAccess<'a>,
}

/// One Read access result.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum AccessResult<'a> {
    /// Data access error integer.
    Failure(i64),
    /// Successfully returned MMS Data value.
    Success(Data<'a>),
}

/// MMS Read response.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct ReadResponse<'a> {
    /// Ordered results corresponding to requested variables.
    pub results: Vec<AccessResult<'a>>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for ReadResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadResponse")
            .field("result_count", &self.results.len())
            .finish_non_exhaustive()
    }
}

/// MMS Write request.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct WriteRequest<'a> {
    /// Variables to write.
    pub variables: VariableAccess<'a>,
    /// Values corresponding to the variables.
    pub values: Vec<Data<'a>>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for WriteRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteRequest")
            .field("variables", &self.variables)
            .field("value_count", &self.values.len())
            .finish_non_exhaustive()
    }
}

/// Definition used to create an MMS named variable list (an IEC 61850 data set).
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct NamedVariableList<'a> {
    /// Name assigned to the list.
    pub name: ObjectName<'a>,
    /// Ordered named variables included in the list.
    pub variables: Vec<ObjectName<'a>>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for NamedVariableList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedVariableList")
            .field("variable_count", &self.variables.len())
            .finish_non_exhaustive()
    }
}

/// Named variable list whose entries may retain AlternateAccess selections.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct NamedVariableListWithAccess<'a> {
    /// Name assigned to the list.
    pub name: ObjectName<'a>,
    /// Ordered variable specifications included in the list.
    pub variables: Vec<VariableSpecification<'a>>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for NamedVariableListWithAccess<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedVariableListWithAccess")
            .field("variable_count", &self.variables.len())
            .finish_non_exhaustive()
    }
}

/// Attributes returned for an MMS named variable list.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct NamedVariableListAttributes<'a> {
    /// Whether the peer permits deletion of this list.
    pub deletable: bool,
    /// Ordered named variables included in the list.
    pub variables: Vec<ObjectName<'a>>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for NamedVariableListAttributes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedVariableListAttributes")
            .field("deletable", &self.deletable)
            .field("count", &self.variables.len())
            .finish_non_exhaustive()
    }
}

/// Named variable list attributes retaining per-entry AlternateAccess selections.
#[derive(Clone, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct NamedVariableListAttributesWithAccess<'a> {
    /// Whether the peer permits deletion of this list.
    pub deletable: bool,
    /// Ordered variable specifications included in the list.
    pub variables: Vec<VariableSpecification<'a>>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for NamedVariableListAttributesWithAccess<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedVariableListAttributesWithAccess")
            .field("deletable", &self.deletable)
            .field("count", &self.variables.len())
            .finish_non_exhaustive()
    }
}

/// Scope used by DeleteNamedVariableList.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(i64)]
pub enum DeleteScope {
    /// Delete only the explicitly supplied names.
    #[default]
    Specific = 0,
    /// Delete deletable association-specific lists.
    Association = 1,
    /// Delete deletable lists in one domain.
    Domain = 2,
    /// Delete deletable VMD-specific lists.
    Vmd = 3,
}

/// DeleteNamedVariableList request.
#[derive(Clone, Default, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub struct DeleteNamedVariableListRequest<'a> {
    /// Selection scope; `Specific` is the ASN.1 default.
    pub scope: DeleteScope,
    /// Explicit names used with [`DeleteScope::Specific`].
    pub names: Vec<ObjectName<'a>>,
    /// Domain identifier used with [`DeleteScope::Domain`].
    pub domain: Option<&'a [u8]>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for DeleteNamedVariableListRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeleteNamedVariableListRequest")
            .field("scope", &self.scope)
            .field("name_count", &self.names.len())
            .field("has_domain", &self.domain.is_some())
            .finish_non_exhaustive()
    }
}

/// DeleteNamedVariableList response counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeleteNamedVariableListResponse {
    /// Number of lists matching the request.
    pub number_matched: u32,
    /// Number of lists actually deleted.
    pub number_deleted: u32,
}

/// One Write response element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteResult {
    /// Data access error integer.
    Failure(i64),
    /// Write succeeded.
    Success,
}

/// Resource limits for variable access PDUs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VariableAccessLimits {
    /// Maximum variables or results in one service PDU.
    pub max_items: usize,
    /// Maximum octets in an object identifier string.
    pub max_identifier_length: usize,
    /// Limits used for nested MMS Data values.
    pub data: DataLimits,
    /// Maximum selections in one nested AlternateAccess path.
    pub max_alternate_access_depth: usize,
}

impl Default for VariableAccessLimits {
    fn default() -> Self {
        Self {
            max_items: 1024,
            max_identifier_length: 256,
            data: DataLimits::default(),
            max_alternate_access_depth: 32,
        }
    }
}

/// Variable access codec error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VariableAccessError {
    /// The allocator refused storage for a validated owned encoding or result.
    AllocationFailed,
    /// Confirmed PDU framing failed.
    Confirmed(ConfirmedError),
    /// Nested BER decoding failed.
    Ber(BerDecodeError),
    /// Encoded size overflow or caller output capacity failure.
    BerSlice(SliceEncodeError),
    /// Read/Write response does not contain the expected number of results.
    ResultCountMismatch {
        /// Expected result count supplied by the caller.
        expected: usize,
        /// Actual complete validated result count.
        actual: usize,
    },
    /// Returned Read names/selections or supplied snapshot differ from an explicit request contract.
    ReadSpecificationMismatch,
    /// MMS Data encoding or decoding failed.
    Data(DataError),
    /// Required tag does not match.
    UnexpectedTag {
        /// Required tag.
        expected: Tag,
        /// Received tag.
        actual: Tag,
    },
    /// Required field is absent or trailing data is present.
    MissingField(&'static str),
    /// A field that may occur once was repeated.
    DuplicateField(&'static str),
    /// A resolved type structure repeats a named component.
    DuplicateTypeComponent,
    /// A decoded representation is valid but outside this implementation's supported profile.
    UnsupportedRepresentation(&'static str),
    /// BOOLEAN contents do not contain exactly one octet.
    InvalidBoolean,
    /// DeleteNamedVariableList scope is outside its defined range.
    InvalidDeleteScope(i64),
    /// DeleteNamedVariableList response counter is negative or too wide.
    InvalidCounter(i64),
    /// Alternate access index/range is negative, too wide, or empty.
    InvalidAlternateAccess,
    /// Identifier is outside the supported VisibleString subset.
    InvalidIdentifier,
    /// A typed Write value does not preserve the selected range/all-elements array shape.
    WriteSelectionShapeMismatch {
        /// Zero-based explicit variable position.
        member: usize,
    },
    /// Write variable and data counts differ.
    WriteCountMismatch {
        /// Number of addressed variables.
        variables: usize,
        /// Number of supplied values.
        values: usize,
    },
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for VariableAccessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailed => formatter.write_str("variable-access allocation failed"),
            Self::Confirmed(error) => error.fmt(formatter),
            Self::Ber(error) => error.fmt(formatter),
            Self::ReadSpecificationMismatch => {
                formatter.write_str("Read specification differs from retained contract")
            }
            Self::Data(error) => error.fmt(formatter),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::ResultCountMismatch { expected, actual } => {
                write!(formatter, "expected {expected} results, received {actual}")
            }
            Self::UnexpectedTag { expected, actual } => write!(
                formatter,
                "unexpected variable-access tag {actual:?}, expected {expected:?}"
            ),
            Self::MissingField(field) => write!(formatter, "missing variable-access field {field}"),
            Self::DuplicateField(field) => {
                write!(formatter, "duplicate variable-access field {field}")
            }
            Self::DuplicateTypeComponent => formatter.write_str("duplicate type component name"),
            Self::UnsupportedRepresentation(profile) => write!(
                formatter,
                "unsupported variable-access representation {profile}"
            ),
            Self::InvalidBoolean => formatter.write_str("invalid variable-access BOOLEAN"),
            Self::InvalidDeleteScope(value) => {
                write!(
                    formatter,
                    "invalid named-variable-list delete scope {value}"
                )
            }
            Self::InvalidCounter(value) => {
                write!(
                    formatter,
                    "invalid named-variable-list response counter {value}"
                )
            }
            Self::InvalidAlternateAccess => formatter.write_str("invalid MMS alternate access"),
            Self::InvalidIdentifier => formatter.write_str("invalid MMS object identifier"),
            Self::WriteSelectionShapeMismatch { member } => write!(
                formatter,
                "Write value {member} does not match its selected array shape"
            ),
            Self::WriteCountMismatch { variables, values } => write!(
                formatter,
                "{variables} write variables have {values} values"
            ),
            Self::ResourceLimitExceeded { resource, limit } => write!(
                formatter,
                "variable-access {resource} exceeds limit {limit}"
            ),
        }
    }
}

impl Error for VariableAccessError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Confirmed(error) => Some(error),
            Self::Ber(error) => Some(error),
            Self::Data(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ConfirmedError> for VariableAccessError {
    fn from(error: ConfirmedError) -> Self {
        Self::Confirmed(error)
    }
}
#[cfg(feature = "alloc")]
impl From<alloc::collections::TryReserveError> for VariableAccessError {
    fn from(_: alloc::collections::TryReserveError) -> Self {
        Self::AllocationFailed
    }
}
impl From<BerDecodeError> for VariableAccessError {
    fn from(error: BerDecodeError) -> Self {
        Self::Ber(error)
    }
}
impl From<DataError> for VariableAccessError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

fn validate_identifier(
    identifier: &[u8],
    limits: VariableAccessLimits,
) -> Result<(), VariableAccessError> {
    if identifier.len() > limits.max_identifier_length {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "identifier length",
            limit: limits.max_identifier_length,
        });
    }
    if identifier.iter().all(|octet| (0x20..=0x7e).contains(octet)) {
        Ok(())
    } else {
        Err(VariableAccessError::InvalidIdentifier)
    }
}

pub(crate) fn decode_object_name(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<ObjectName<'_>, VariableAccessError> {
    let (name, remainder) = decode_tlv(input)?;
    if !remainder.is_empty() {
        return Err(VariableAccessError::MissingField("single object name"));
    }
    match name.tag {
        VMD_SPECIFIC => {
            validate_identifier(name.value, limits)?;
            Ok(ObjectName::VmdSpecific(name.value))
        }
        DOMAIN_SPECIFIC => {
            let (domain, fields) = decode_tlv(name.value)?;
            let (item, fields) = decode_tlv(fields)?;
            if domain.tag != VISIBLE_STRING || item.tag != VISIBLE_STRING || !fields.is_empty() {
                return Err(VariableAccessError::MissingField(
                    "domain-specific object name",
                ));
            }
            validate_identifier(domain.value, limits)?;
            validate_identifier(item.value, limits)?;
            Ok(ObjectName::DomainSpecific {
                domain_id: domain.value,
                item_id: item.value,
            })
        }
        AA_SPECIFIC => {
            validate_identifier(name.value, limits)?;
            Ok(ObjectName::AssociationSpecific(name.value))
        }
        _ => Err(VariableAccessError::UnexpectedTag {
            expected: VMD_SPECIFIC,
            actual: name.tag,
        }),
    }
}

fn decode_u32(contents: &[u8]) -> Result<u32, VariableAccessError> {
    u32::try_from(decode_i64(contents)?).map_err(|_| VariableAccessError::InvalidAlternateAccess)
}

fn decode_access_step(
    tag: Tag,
    value: &[u8],
    nested: bool,
    limits: VariableAccessLimits,
) -> Result<AlternateAccessStep<'_>, VariableAccessError> {
    let component = Tag::new(Class::ContextSpecific, false, u32::from(!nested));
    let index = Tag::new(Class::ContextSpecific, false, if nested { 1 } else { 2 });
    let range = Tag::new(Class::ContextSpecific, true, if nested { 2 } else { 3 });
    let all = Tag::new(Class::ContextSpecific, false, if nested { 3 } else { 4 });
    if tag == component {
        validate_identifier(value, limits)?;
        return Ok(AlternateAccessStep::Component(value));
    }
    if tag == index {
        return Ok(AlternateAccessStep::Index(decode_u32(value)?));
    }
    if tag == range {
        let (low, fields) = decode_tlv(value)?;
        let (count, fields) = decode_tlv(fields)?;
        if low.tag != LOW_INDEX || count.tag != NUMBER_OF_ELEMENTS || !fields.is_empty() {
            return Err(VariableAccessError::MissingField(
                "alternate access index range",
            ));
        }
        let number_of_elements = decode_u32(count.value)?;
        if number_of_elements == 0 {
            return Err(VariableAccessError::InvalidAlternateAccess);
        }
        return Ok(AlternateAccessStep::IndexRange {
            low_index: decode_u32(low.value)?,
            number_of_elements,
        });
    }
    if tag == all && value.is_empty() {
        return Ok(AlternateAccessStep::AllElements);
    }
    Err(VariableAccessError::UnexpectedTag {
        expected: component,
        actual: tag,
    })
}

fn expect_service(pdu: ConfirmedPdu<'_>, tag: Tag) -> Result<&[u8], VariableAccessError> {
    let actual = Tag::new(
        Class::ContextSpecific,
        pdu.service.constructed,
        pdu.service.tag_number,
    );
    if actual == tag {
        Ok(pdu.service.contents)
    } else {
        Err(VariableAccessError::UnexpectedTag {
            expected: tag,
            actual,
        })
    }
}

/// Encodes a Read request atomically using default limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid identifiers or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_read_request(
    invoke_id: u32,
    request: &ReadRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_read_request_with_limits(invoke_id, request, VariableAccessLimits::default(), output)
}

/// Encodes a Read request atomically using explicit limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid identifiers or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_read_request_with_limits(
    invoke_id: u32,
    request: &ReadRequest<'_>,
    limits: VariableAccessLimits,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_read_request(invoke_id, request, limits, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_read_request(
    invoke_id: u32,
    request: &ReadRequest<'_>,
    limits: VariableAccessLimits,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let request = BorrowedReadRequest {
        specification_with_result: request.specification_with_result,
        variables: BorrowedVariableAccess::from_owned(&request.variables),
    };
    crate::writer::append_bounded(output, maximum, |writer| {
        requests::encode_read(invoke_id, request, limits, writer)
    })
}

/// Decodes a Read request using default limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed fields or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_read_request(input: &[u8]) -> Result<(u32, ReadRequest<'_>), VariableAccessError> {
    decode_read_request_with_limits(input, VariableAccessLimits::default())
}

/// Decodes a Read request using explicit limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed fields or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_read_request_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, ReadRequest<'_>), VariableAccessError> {
    let (invoke_id, request) = decode_read_request_borrowed_with_limits(input, limits)?;
    Ok((
        invoke_id,
        ReadRequest {
            specification_with_result: request.specification_with_result,
            variables: request.variables.to_owned(),
        },
    ))
}

/// Encodes a Read response atomically using default limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid Data or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_read_response(
    invoke_id: u32,
    response: &ReadResponse<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_read_response(invoke_id, response, usize::MAX, output)
}

/// Append a complete Read response only if it fits the supplied PDU budget.
/// # Errors
/// Invalid Data, exceeded codec quotas or insufficient PDU budget.
#[cfg(feature = "alloc")]
pub fn encode_bounded_read_response(
    invoke_id: u32,
    response: &ReadResponse<'_>,
    maximum_pdu_bytes: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    crate::writer::append_bounded(output, maximum_pdu_bytes, |writer| {
        borrowed::encode_read_response(
            invoke_id,
            BorrowedAccessResults::from_owned(&response.results),
            VariableAccessLimits::default(),
            writer,
        )
    })
}

/// Decodes a Read response using default limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed results or Data values.
#[cfg(feature = "alloc")]
pub fn decode_read_response(input: &[u8]) -> Result<(u32, ReadResponse<'_>), VariableAccessError> {
    decode_read_response_with_limits(input, VariableAccessLimits::default())
}

/// Decodes a Read response using explicit limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed results or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_read_response_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, ReadResponse<'_>), VariableAccessError> {
    let (id, results) = decode_read_response_borrowed_with_limits(input, limits)?;
    Ok((
        id,
        ReadResponse {
            results: results.iter().map(BorrowedAccessResult::to_owned).collect(),
        },
    ))
}

/// Encodes a Write request atomically using default limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for mismatched counts, invalid names/Data, or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_write_request(
    invoke_id: u32,
    request: &WriteRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_write_request_with_limits(invoke_id, request, VariableAccessLimits::default(), output)
}

/// Encodes a Write request atomically using explicit limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for mismatched counts, invalid names/Data, or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_write_request_with_limits(
    invoke_id: u32,
    request: &WriteRequest<'_>,
    limits: VariableAccessLimits,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_write_request(invoke_id, request, limits, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_write_request(
    invoke_id: u32,
    request: &WriteRequest<'_>,
    limits: VariableAccessLimits,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let request = BorrowedWriteRequest {
        variables: BorrowedVariableAccess::from_owned(&request.variables),
        values: crate::data::BorrowedDataValues::from_owned(&request.values),
    };
    crate::writer::append_bounded(output, maximum, |writer| {
        requests::encode_write(invoke_id, request, limits, writer)
    })
}

/// Decodes a Write request using default limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed values, mismatched counts, or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_write_request(input: &[u8]) -> Result<(u32, WriteRequest<'_>), VariableAccessError> {
    decode_write_request_with_limits(input, VariableAccessLimits::default())
}

/// Decodes an owned Write request through the shared engine with explicit quotas.
/// # Errors
/// Malformed fields/Data, invalid selections, mismatched counts or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_write_request_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, WriteRequest<'_>), VariableAccessError> {
    let (invoke_id, request) = decode_write_request_borrowed_with_limits(input, limits)?;
    Ok((
        invoke_id,
        WriteRequest {
            variables: request.variables.to_owned(),
            values: request
                .values
                .iter()
                .map(crate::data::BorrowedData::to_owned)
                .collect(),
        },
    ))
}

/// Encodes a Write response.
/// # Panics
/// Panics if the complete appended encoded size overflows addressable memory.
/// The existing infallible signature and unrestricted encode result count are retained.
#[cfg(feature = "alloc")]
pub fn encode_write_response(invoke_id: u32, results: &[WriteResult], output: &mut Vec<u8>) {
    crate::writer::append(output, |writer| {
        borrowed::encode_write_response(
            invoke_id,
            BorrowedWriteResults::from_slice(results),
            VariableAccessLimits {
                max_items: usize::MAX,
                ..VariableAccessLimits::default()
            },
            writer,
        )
    })
    .expect("Write response encoded size");
}

/// Decodes a Write response.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed results or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_write_response(input: &[u8]) -> Result<(u32, Vec<WriteResult>), VariableAccessError> {
    decode_write_response_with_limits(input, VariableAccessLimits::default())
}

/// Decodes a Write response using explicit limits.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed results or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_write_response_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, Vec<WriteResult>), VariableAccessError> {
    let (id, results) = decode_write_response_borrowed_with_limits(input, limits)?;
    Ok((id, results.iter().collect()))
}

/// Encodes a DefineNamedVariableList request atomically.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_define_named_variable_list_request(
    invoke_id: u32,
    definition: &NamedVariableList<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let definition = BorrowedNamedVariableList {
        name: definition.name,
        variables: BorrowedVariables::from_names(&definition.variables),
    };
    crate::writer::append(output, |writer| {
        named_lists::encode_define(
            invoke_id,
            definition,
            VariableAccessLimits::default(),
            writer,
        )
    })
}

/// Encodes a DefineNamedVariableList request retaining per-entry AlternateAccess atomically.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid names/access paths or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_define_named_variable_list_request_with_access(
    invoke_id: u32,
    definition: &NamedVariableListWithAccess<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_define_named_variable_list_request(invoke_id, definition, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_define_named_variable_list_request(
    invoke_id: u32,
    definition: &NamedVariableListWithAccess<'_>,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let definition = BorrowedNamedVariableList {
        name: definition.name,
        variables: BorrowedVariables::from_owned(&definition.variables),
    };
    crate::writer::append_bounded(output, maximum, |writer| {
        named_lists::encode_define(
            invoke_id,
            definition,
            VariableAccessLimits::default(),
            writer,
        )
    })
}

/// Decodes a DefineNamedVariableList request.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_define_named_variable_list_request(
    input: &[u8],
) -> Result<(u32, NamedVariableList<'_>), VariableAccessError> {
    let (id, definition) = named_lists::decode_define(
        input,
        VariableAccessLimits::default(),
        specifications::DefinitionProfile::NamedPlain,
    )?;
    Ok((
        id,
        NamedVariableList {
            name: definition.name,
            variables: definition
                .variables
                .iter()
                .map(|variable| variable.name)
                .collect(),
        },
    ))
}

/// Decodes a DefineNamedVariableList request retaining per-entry AlternateAccess.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed names/access paths or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_define_named_variable_list_request_with_access(
    input: &[u8],
) -> Result<(u32, NamedVariableListWithAccess<'_>), VariableAccessError> {
    let (id, definition) =
        decode_define_named_variable_list_request_borrowed(input, VariableAccessLimits::default())?;
    Ok((
        id,
        NamedVariableListWithAccess {
            name: definition.name,
            variables: collect_variable_specifications(definition.variables),
        },
    ))
}

/// Encodes an empty successful DefineNamedVariableList response.
/// # Panics
/// Panics if the appended encoded size exceeds addressable memory.
#[cfg(feature = "alloc")]
pub fn encode_define_named_variable_list_response(invoke_id: u32, output: &mut Vec<u8>) {
    crate::writer::append(output, |writer| {
        named_lists::encode_define_response(invoke_id, writer)
    })
    .expect("encoded Define response exceeds addressable memory");
}

/// Decodes an empty successful DefineNamedVariableList response.
///
/// # Errors
///
/// Returns [`VariableAccessError`] when the response has the wrong service or non-empty contents.
pub fn decode_define_named_variable_list_response(
    input: &[u8],
) -> Result<u32, VariableAccessError> {
    let pdu = decode_confirmed_response(input)?;
    if !expect_service(pdu, DEFINE_NAMED_VARIABLE_LIST_RESPONSE)?.is_empty() {
        return Err(VariableAccessError::MissingField(
            "empty DefineNamedVariableList response",
        ));
    }
    Ok(pdu.invoke_id)
}

/// Encodes a GetNamedVariableListAttributes request atomically.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for an invalid list name.
#[cfg(feature = "alloc")]
pub fn encode_get_named_variable_list_attributes_request(
    invoke_id: u32,
    name: ObjectName<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_named_variable_list_attributes_request(invoke_id, name, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_named_variable_list_attributes_request(
    invoke_id: u32,
    name: ObjectName<'_>,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    crate::writer::append_bounded(output, maximum, |writer| {
        named_lists::encode_attributes_request(
            invoke_id,
            name,
            VariableAccessLimits::default(),
            writer,
        )
    })
}

/// Decodes a GetNamedVariableListAttributes request.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for a malformed list name.
pub fn decode_get_named_variable_list_attributes_request(
    input: &[u8],
) -> Result<(u32, ObjectName<'_>), VariableAccessError> {
    decode_get_named_variable_list_attributes_request_borrowed(
        input,
        VariableAccessLimits::default(),
    )
}

/// Encodes a GetNamedVariableListAttributes response atomically.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_get_named_variable_list_attributes_response(
    invoke_id: u32,
    attributes: &NamedVariableListAttributes<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let attributes = BorrowedNamedVariableListAttributes {
        deletable: attributes.deletable,
        variables: BorrowedVariables::from_names(&attributes.variables),
    };
    crate::writer::append(output, |writer| {
        named_lists::encode_attributes(
            invoke_id,
            attributes,
            VariableAccessLimits::default(),
            writer,
        )
    })
}

/// Encodes named-variable-list attributes retaining per-entry AlternateAccess atomically.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid names/access paths or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_get_named_variable_list_attributes_response_with_access(
    invoke_id: u32,
    attributes: &NamedVariableListAttributesWithAccess<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_named_variable_list_attributes_response(
        invoke_id,
        attributes,
        usize::MAX,
        output,
    )
}

/// Append the complete list attributes response only if it fits the PDU budget.
/// # Errors
/// Invalid names or selections, exceeded codec quotas or insufficient PDU budget.
#[cfg(feature = "alloc")]
pub fn encode_bounded_named_variable_list_attributes_response(
    invoke_id: u32,
    attributes: &NamedVariableListAttributesWithAccess<'_>,
    maximum_pdu_bytes: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let attributes = BorrowedNamedVariableListAttributes {
        deletable: attributes.deletable,
        variables: BorrowedVariables::from_owned(&attributes.variables),
    };
    crate::writer::append_bounded(output, maximum_pdu_bytes, |writer| {
        named_lists::encode_attributes(
            invoke_id,
            attributes,
            VariableAccessLimits::default(),
            writer,
        )
    })
}

/// Decodes a GetNamedVariableListAttributes response.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed fields or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_get_named_variable_list_attributes_response(
    input: &[u8],
) -> Result<(u32, NamedVariableListAttributes<'_>), VariableAccessError> {
    let (id, attributes) = named_lists::decode_attributes(
        input,
        VariableAccessLimits::default(),
        specifications::DefinitionProfile::NamedPlain,
    )?;
    Ok((
        id,
        NamedVariableListAttributes {
            deletable: attributes.deletable,
            variables: attributes
                .variables
                .iter()
                .map(|variable| variable.name)
                .collect(),
        },
    ))
}

/// Decodes named-variable-list attributes retaining per-entry AlternateAccess.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed fields/access paths or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_get_named_variable_list_attributes_response_with_access(
    input: &[u8],
) -> Result<(u32, NamedVariableListAttributesWithAccess<'_>), VariableAccessError> {
    let (id, attributes) = decode_get_named_variable_list_attributes_response_borrowed(
        input,
        VariableAccessLimits::default(),
    )?;
    Ok((
        id,
        NamedVariableListAttributesWithAccess {
            deletable: attributes.deletable,
            variables: collect_variable_specifications(attributes.variables),
        },
    ))
}

/// Encodes a DeleteNamedVariableList request atomically.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_delete_named_variable_list_request(
    invoke_id: u32,
    request: &DeleteNamedVariableListRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    encode_bounded_delete_named_variable_list_request(invoke_id, request, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_delete_named_variable_list_request(
    invoke_id: u32,
    request: &DeleteNamedVariableListRequest<'_>,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let request = BorrowedDeleteNamedVariableListRequest {
        scope: request.scope,
        names: BorrowedObjectNames::from_slice(&request.names),
        domain: request.domain,
    };
    crate::writer::append_bounded(output, maximum, |writer| {
        named_lists::encode_delete(invoke_id, request, VariableAccessLimits::default(), writer)
    })
}

/// Decodes a DeleteNamedVariableList request.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed fields, scope, or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_delete_named_variable_list_request(
    input: &[u8],
) -> Result<(u32, DeleteNamedVariableListRequest<'_>), VariableAccessError> {
    let (id, request) =
        decode_delete_named_variable_list_request_borrowed(input, VariableAccessLimits::default())?;
    Ok((
        id,
        DeleteNamedVariableListRequest {
            scope: request.scope,
            names: request.names.iter().collect(),
            domain: request.domain,
        },
    ))
}

/// Encodes a DeleteNamedVariableList response.
/// # Panics
/// Panics if the appended encoded size exceeds addressable memory.
#[cfg(feature = "alloc")]
pub fn encode_delete_named_variable_list_response(
    invoke_id: u32,
    response: DeleteNamedVariableListResponse,
    output: &mut Vec<u8>,
) {
    crate::writer::append(output, |writer| {
        named_lists::encode_delete_response(invoke_id, response, writer)
    })
    .expect("encoded Delete response exceeds addressable memory");
}

/// Decodes a DeleteNamedVariableList response.
///
/// # Errors
///
/// Returns [`VariableAccessError`] for malformed or out-of-range counters.
pub fn decode_delete_named_variable_list_response(
    input: &[u8],
) -> Result<(u32, DeleteNamedVariableListResponse), VariableAccessError> {
    let pdu = decode_confirmed_response(input)?;
    let service = expect_service(pdu, DELETE_NAMED_VARIABLE_LIST)?;
    let (matched, fields) = decode_tlv(service)?;
    let (deleted, trailing) = decode_tlv(fields)?;
    if matched.tag != NUMBER_MATCHED || deleted.tag != NUMBER_DELETED || !trailing.is_empty() {
        return Err(VariableAccessError::UnexpectedTag {
            expected: NUMBER_MATCHED,
            actual: matched.tag,
        });
    }
    let number_matched = decode_i64(matched.value)?;
    let number_deleted = decode_i64(deleted.value)?;
    Ok((
        pdu.invoke_id,
        DeleteNamedVariableListResponse {
            number_matched: u32::try_from(number_matched)
                .map_err(|_| VariableAccessError::InvalidCounter(number_matched))?,
            number_deleted: u32::try_from(number_deleted)
                .map_err(|_| VariableAccessError::InvalidCounter(number_deleted))?,
        },
    ))
}

#[cfg(all(test, feature = "alloc"))]
mod tests;

impl From<SliceEncodeError> for VariableAccessError {
    fn from(error: SliceEncodeError) -> Self {
        Self::BerSlice(error)
    }
}
pub(crate) mod borrowed;
pub use borrowed::{
    BorrowedAccessResult, BorrowedAccessResultIter, BorrowedAccessResults, BorrowedReadResponse,
    BorrowedWriteResultIter, BorrowedWriteResults, decode_object_name_borrowed,
    decode_read_response_borrowed, decode_read_response_borrowed_with_limits,
    decode_read_response_with_specification_borrowed, decode_write_response_borrowed,
    decode_write_response_borrowed_with_limits, encode_object_name_into, encode_read_response_into,
    encode_read_response_into_with_limits, encode_read_response_with_specification_into,
    encode_write_response_into, encode_write_response_into_with_limits,
    measure_repeated_write_response,
};

mod alternate;
pub(crate) mod requests;
mod specifications;
pub use alternate::{
    BorrowedAccessBranch, BorrowedAccessBranchIter, BorrowedAccessBranches, BorrowedAccessPath,
    BorrowedAccessStepIter, BorrowedAlternateAccess,
};
pub use requests::{
    BorrowedReadRequest, BorrowedWriteRequest, decode_read_request_borrowed,
    decode_read_request_borrowed_with_limits, decode_write_request_borrowed,
    decode_write_request_borrowed_with_limits, encode_read_request_into,
    encode_read_request_into_with_limits, encode_write_request_into,
    encode_write_request_into_with_limits,
};
pub(crate) use specifications::GeneratedVariableSource;
pub use specifications::{
    BorrowedVariableAccess, BorrowedVariableIter, BorrowedVariableSpecification, BorrowedVariables,
};

pub(crate) mod named_lists;
pub use named_lists::{
    BorrowedDeleteNamedVariableListRequest, BorrowedNamedVariableList,
    BorrowedNamedVariableListAttributes, BorrowedObjectNameIter, BorrowedObjectNames,
    decode_define_named_variable_list_request_borrowed,
    decode_delete_named_variable_list_request_borrowed,
    decode_get_named_variable_list_attributes_request_borrowed,
    decode_get_named_variable_list_attributes_response_borrowed,
    encode_define_named_variable_list_request_into,
    encode_define_named_variable_list_response_into,
    encode_delete_named_variable_list_request_into,
    encode_delete_named_variable_list_response_into,
    encode_get_named_variable_list_attributes_request_into,
    encode_get_named_variable_list_attributes_response_into,
    measure_define_named_variable_list_request,
};

#[cfg(feature = "alloc")]
fn collect_variable_specifications(
    variables: BorrowedVariables<'_>,
) -> Vec<VariableSpecification<'_>> {
    variables
        .iter()
        .map(|variable| VariableSpecification {
            name: variable.name,
            alternate_access: variable
                .alternate_access
                .map(BorrowedAlternateAccess::to_owned),
        })
        .collect()
}
