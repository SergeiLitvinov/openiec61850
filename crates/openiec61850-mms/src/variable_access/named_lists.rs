//! Caller-storage named-list management, sharing variable and AlternateAccess engines.
use super::specifications::{DefinitionProfile, decode_definitions, encode_definitions};
use super::{
    ATTRIBUTE_VARIABLES, BorrowedVariables, DEFINE_NAMED_VARIABLE_LIST,
    DEFINE_NAMED_VARIABLE_LIST_RESPONSE, DELETE_DOMAIN, DELETE_NAMED_VARIABLE_LIST, DELETE_NAMES,
    DELETE_SCOPE, DeleteNamedVariableListResponse, DeleteScope, GET_NAMED_VARIABLE_LIST_ATTRIBUTES,
    LIST_OF_VARIABLE, MMS_DELETABLE, NUMBER_DELETED, NUMBER_MATCHED, ObjectName,
    VariableAccessError, VariableAccessLimits, borrowed, decode_object_name, expect_service,
    validate_identifier,
};
use crate::confirmed::{
    decode_confirmed_request, decode_confirmed_response, encode_confirmed_with,
};
use crate::writer::{Writer, encode_into};
use core::iter::FusedIterator;
use openiec61850_ber::{Class, Tag, decode_i64, decode_tlv};

const REQUEST: Tag = Tag::new(Class::ContextSpecific, true, 0);
const RESPONSE: Tag = Tag::new(Class::ContextSpecific, true, 1);

/// Named-list definition with caller-owned or completely validated wire-backed entries.
///
/// ```
/// use openiec61850_mms::variable_access::*;
/// let names = [ObjectName::VmdSpecific(b"measurement")];
/// let definition = BorrowedNamedVariableList {
///     name: ObjectName::AssociationSpecific(b"dataSet"),
///     variables: BorrowedVariables::from_names(&names),
/// };
/// let mut output = [0; 128];
/// let limits = VariableAccessLimits::default();
/// let length = encode_define_named_variable_list_request_into(1, definition, limits, &mut output)?;
/// assert_eq!(decode_define_named_variable_list_request_borrowed(&output[..length], limits)?, (1, definition));
/// # Ok::<(), VariableAccessError>(())
/// ```
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedNamedVariableList<'a> {
    /// Assigned list name.
    pub name: ObjectName<'a>,
    /// Ordered variables, optionally with AlternateAccess.
    pub variables: BorrowedVariables<'a>,
}

impl core::fmt::Debug for BorrowedNamedVariableList<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedNamedVariableList")
            .field("variables", &self.variables)
            .finish_non_exhaustive()
    }
}
/// Named-list attributes with caller-owned or completely validated wire-backed entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedNamedVariableListAttributes<'a> {
    /// Whether the peer permits list deletion.
    pub deletable: bool,
    /// Ordered variables, optionally with AlternateAccess.
    pub variables: BorrowedVariables<'a>,
}
#[derive(Clone, Copy, Debug)]
enum NamesSource<'a> {
    Slice(&'a [ObjectName<'a>]),
    Wire(&'a [u8]),
}
/// Object-name sequence backed by application storage or a completely validated Delete request.
#[derive(Clone, Copy)]
pub struct BorrowedObjectNames<'a> {
    source: NamesSource<'a>,
    count: usize,
    limits: VariableAccessLimits,
}

impl core::fmt::Debug for BorrowedObjectNames<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedObjectNames")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedObjectNames<'a> {
    /// Reference application names; encoding validates every identifier.
    pub fn from_slice(names: &'a [ObjectName<'a>]) -> Self {
        Self {
            source: NamesSource::Slice(names),
            count: names.len(),
            limits: VariableAccessLimits::default(),
        }
    }
    /// Number of names.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether there are no names.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused iterator borrowing original names or immutable wire.
    pub const fn iter(self) -> BorrowedObjectNameIter<'a> {
        BorrowedObjectNameIter {
            source: self.source,
            remaining: self.count,
            limits: self.limits,
        }
    }
}
impl PartialEq for BorrowedObjectNames<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedObjectNames<'_> {}
/// Cloneable object-name iterator; incoming wire has been fully validated before publication.
#[derive(Clone)]
pub struct BorrowedObjectNameIter<'a> {
    source: NamesSource<'a>,
    remaining: usize,
    limits: VariableAccessLimits,
}

impl core::fmt::Debug for BorrowedObjectNameIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedObjectNameIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedObjectNameIter<'a> {
    type Item = ObjectName<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let name = match self.source {
            NamesSource::Slice(names) => {
                let (name, rest) = names.split_first()?;
                self.source = NamesSource::Slice(rest);
                *name
            }
            NamesSource::Wire(bytes) => {
                let (_, rest) = decode_tlv(bytes).ok()?;
                let name =
                    decode_object_name(&bytes[..bytes.len() - rest.len()], self.limits).ok()?;
                self.source = NamesSource::Wire(rest);
                name
            }
        };
        self.remaining -= 1;
        Some(name)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedObjectNameIter<'_> {}
impl FusedIterator for BorrowedObjectNameIter<'_> {}
/// Delete request borrowing all names/domain data; Specific and empty names are the default.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedDeleteNamedVariableListRequest<'a> {
    /// Deletion scope; combinations retain the existing codec profile.
    pub scope: DeleteScope,
    /// Explicit list names.
    pub names: BorrowedObjectNames<'a>,
    /// Optional domain identifier.
    pub domain: Option<&'a [u8]>,
}

impl core::fmt::Debug for BorrowedDeleteNamedVariableListRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedDeleteNamedVariableListRequest")
            .field("scope", &self.scope)
            .field("name_count", &self.names.len())
            .field("has_domain", &self.domain.is_some())
            .finish_non_exhaustive()
    }
}
impl Default for BorrowedDeleteNamedVariableListRequest<'_> {
    fn default() -> Self {
        Self {
            scope: DeleteScope::Specific,
            names: BorrowedObjectNames::from_slice(&[]),
            domain: None,
        }
    }
}
fn field(tag: Tag, bytes: &[u8], writer: &mut Writer<'_>) -> Result<(), VariableAccessError> {
    writer.header(tag, bytes.len())?;
    writer.raw(bytes)?;
    Ok(())
}
fn variable_list(
    tag: Tag,
    variables: BorrowedVariables<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    let contents = |writer: &mut Writer<'_>| {
        encode_definitions(variables, limits, "named-variable-list item count", writer)
    };
    writer.tlv_with(tag, contents)
}
pub(crate) fn encode_define(
    id: u32,
    definition: BorrowedNamedVariableList<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_confirmed_with(
        REQUEST,
        id,
        DEFINE_NAMED_VARIABLE_LIST,
        |writer| {
            borrowed::encode_object_name(definition.name, limits, writer)?;
            variable_list(LIST_OF_VARIABLE, definition.variables, limits, writer)
        },
        writer,
    )
}
/// Encode DefineNamedVariableList atomically in caller output, with AlternateAccess support.
/// # Errors
/// Invalid names/selections, item/depth/identifier quotas, output capacity or size overflow.
pub fn encode_define_named_variable_list_request_into(
    id: u32,
    definition: BorrowedNamedVariableList<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_define(id, definition, limits, writer)
    })
}
/// Validate and measure a complete Define request through the original shared encoder.
/// No allocation or output mutation; useful for bounded offline construction and caller storage.
/// # Errors
/// The same name/selection/member/depth quotas or checked size overflow as encoding.
pub fn measure_define_named_variable_list_request(
    id: u32,
    definition: BorrowedNamedVariableList<'_>,
    limits: VariableAccessLimits,
) -> Result<usize, VariableAccessError> {
    crate::writer::measured(|writer| encode_define(id, definition, limits, writer))
}
pub(super) fn decode_define(
    input: &[u8],
    limits: VariableAccessLimits,
    profile: DefinitionProfile,
) -> Result<(u32, BorrowedNamedVariableList<'_>), VariableAccessError> {
    let pdu = decode_confirmed_request(input)?;
    let service = expect_service(pdu, DEFINE_NAMED_VARIABLE_LIST)?;
    let (_, fields) = decode_tlv(service)?;
    let name = decode_object_name(&service[..service.len() - fields.len()], limits)?;
    let (variables, trailing) = decode_tlv(fields)?;
    if variables.tag != LIST_OF_VARIABLE || !trailing.is_empty() {
        return Err(VariableAccessError::UnexpectedTag {
            expected: LIST_OF_VARIABLE,
            actual: variables.tag,
        });
    }
    Ok((
        pdu.invoke_id,
        BorrowedNamedVariableList {
            name,
            variables: decode_definitions(variables.value, limits, profile)?,
        },
    ))
}
/// Validate the complete Define request before publishing names and AlternateAccess views.
/// # Errors
/// Malformed fields/names/selections or exceeded explicit quotas.
pub fn decode_define_named_variable_list_request_borrowed(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedNamedVariableList<'_>), VariableAccessError> {
    decode_define(input, limits, DefinitionProfile::NamedAccess)
}
pub(crate) fn encode_define_response(
    id: u32,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_confirmed_with(
        RESPONSE,
        id,
        DEFINE_NAMED_VARIABLE_LIST_RESPONSE,
        |_| Ok(()),
        writer,
    )
}
/// Encode an implicitly tagged NULL Define success into caller output atomically.
/// # Errors
/// Output capacity or encoded size overflow.
pub fn encode_define_named_variable_list_response_into(
    id: u32,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| encode_define_response(id, writer))
}
pub(super) fn encode_attributes_request(
    id: u32,
    name: ObjectName<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_confirmed_with(
        REQUEST,
        id,
        GET_NAMED_VARIABLE_LIST_ATTRIBUTES,
        |writer| borrowed::encode_object_name(name, limits, writer),
        writer,
    )
}
/// Encode GetNamedVariableListAttributes atomically with explicit name quotas.
/// # Errors
/// Invalid name, exceeded identifier quota, output capacity or size overflow.
pub fn encode_get_named_variable_list_attributes_request_into(
    id: u32,
    name: ObjectName<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_attributes_request(id, name, limits, writer)
    })
}
/// Decode the complete attributes request, borrowing the original name bytes.
/// # Errors
/// Malformed fields/name or exceeded identifier quota.
pub fn decode_get_named_variable_list_attributes_request_borrowed(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, ObjectName<'_>), VariableAccessError> {
    let pdu = decode_confirmed_request(input)?;
    Ok((
        pdu.invoke_id,
        decode_object_name(
            expect_service(pdu, GET_NAMED_VARIABLE_LIST_ATTRIBUTES)?,
            limits,
        )?,
    ))
}
pub(crate) fn encode_attributes(
    id: u32,
    attributes: BorrowedNamedVariableListAttributes<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_confirmed_with(
        RESPONSE,
        id,
        GET_NAMED_VARIABLE_LIST_ATTRIBUTES,
        |writer| {
            field(
                MMS_DELETABLE,
                &[if attributes.deletable { 0xff } else { 0 }],
                writer,
            )?;
            variable_list(ATTRIBUTE_VARIABLES, attributes.variables, limits, writer)
        },
        writer,
    )
}
/// Encode list attributes atomically, retaining per-entry AlternateAccess.
/// # Errors
/// Invalid names/selections, item/depth/identifier quotas, output capacity or overflow.
pub fn encode_get_named_variable_list_attributes_response_into(
    id: u32,
    attributes: BorrowedNamedVariableListAttributes<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_attributes(id, attributes, limits, writer)
    })
}
pub(super) fn decode_attributes(
    input: &[u8],
    limits: VariableAccessLimits,
    profile: DefinitionProfile,
) -> Result<(u32, BorrowedNamedVariableListAttributes<'_>), VariableAccessError> {
    let pdu = decode_confirmed_response(input)?;
    let (deletable, fields) = decode_tlv(expect_service(pdu, GET_NAMED_VARIABLE_LIST_ATTRIBUTES)?)?;
    if deletable.tag != MMS_DELETABLE {
        return Err(VariableAccessError::UnexpectedTag {
            expected: MMS_DELETABLE,
            actual: deletable.tag,
        });
    }
    let deletable = match deletable.value {
        [value] => *value != 0,
        _ => return Err(VariableAccessError::InvalidBoolean),
    };
    let (variables, trailing) = decode_tlv(fields)?;
    if variables.tag != ATTRIBUTE_VARIABLES || !trailing.is_empty() {
        return Err(VariableAccessError::UnexpectedTag {
            expected: ATTRIBUTE_VARIABLES,
            actual: variables.tag,
        });
    }
    Ok((
        pdu.invoke_id,
        BorrowedNamedVariableListAttributes {
            deletable,
            variables: decode_definitions(variables.value, limits, profile)?,
        },
    ))
}
/// Validate all attributes and selections before publishing a borrowed response.
/// MMS deletable accepts every nonzero one-octet BER BOOLEAN and encodes canonical ff.
/// # Errors
/// Malformed fields/BOOLEAN/names/selections or exceeded quotas.
pub fn decode_get_named_variable_list_attributes_response_borrowed(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedNamedVariableListAttributes<'_>), VariableAccessError> {
    decode_attributes(input, limits, DefinitionProfile::NamedAccess)
}
pub(crate) fn encode_delete(
    id: u32,
    request: BorrowedDeleteNamedVariableListRequest<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    if request.names.len() > limits.max_items {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "named-variable-list delete count",
            limit: limits.max_items,
        });
    }
    encode_confirmed_with(
        REQUEST,
        id,
        DELETE_NAMED_VARIABLE_LIST,
        |writer| {
            if request.scope != DeleteScope::Specific {
                writer.integer(DELETE_SCOPE, request.scope as i64)?;
            }
            if !request.names.is_empty() {
                let names = |writer: &mut Writer<'_>| {
                    for name in request.names.iter() {
                        borrowed::encode_object_name(name, limits, writer)?;
                    }
                    Ok::<_, VariableAccessError>(())
                };
                writer.tlv_with(DELETE_NAMES, names)?;
            }
            if let Some(domain) = request.domain {
                validate_identifier(domain, limits)?;
                field(DELETE_DOMAIN, domain, writer)?;
            }
            Ok(())
        },
        writer,
    )
}
/// Encode Delete atomically. Specific scope/empty names are omitted as in the existing API.
/// # Errors
/// Invalid names/domain, exceeded quotas, output capacity or encoded size overflow.
pub fn encode_delete_named_variable_list_request_into(
    id: u32,
    request: BorrowedDeleteNamedVariableListRequest<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| encode_delete(id, request, limits, writer))
}
fn decode_names(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<BorrowedObjectNames<'_>, VariableAccessError> {
    let mut fields = input;
    let mut count = 0;
    while !fields.is_empty() {
        if count >= limits.max_items {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: "named-variable-list delete count",
                limit: limits.max_items,
            });
        }
        let (_, rest) = decode_tlv(fields)?;
        decode_object_name(&fields[..fields.len() - rest.len()], limits)?;
        count += 1;
        fields = rest;
    }
    Ok(BorrowedObjectNames {
        source: NamesSource::Wire(input),
        count,
        limits,
    })
}
/// Validate complete Delete fields and every name before publishing borrowed views.
/// Field order and scope/name/domain combinations preserve the existing codec profile.
/// # Errors
/// Duplicate/unknown fields, invalid scope/names/domain or exceeded quotas.
pub fn decode_delete_named_variable_list_request_borrowed(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedDeleteNamedVariableListRequest<'_>), VariableAccessError> {
    let pdu = decode_confirmed_request(input)?;
    let mut fields = expect_service(pdu, DELETE_NAMED_VARIABLE_LIST)?;
    let mut request = BorrowedDeleteNamedVariableListRequest::default();
    let (mut seen_scope, mut seen_names, mut seen_domain) = (false, false, false);
    while !fields.is_empty() {
        let (field, rest) = decode_tlv(fields)?;
        match field.tag {
            DELETE_SCOPE => {
                if seen_scope {
                    return Err(VariableAccessError::DuplicateField("delete scope"));
                }
                request.scope = match decode_i64(field.value)? {
                    0 => DeleteScope::Specific,
                    1 => DeleteScope::Association,
                    2 => DeleteScope::Domain,
                    3 => DeleteScope::Vmd,
                    value => return Err(VariableAccessError::InvalidDeleteScope(value)),
                };
                seen_scope = true;
            }
            DELETE_NAMES => {
                if seen_names {
                    return Err(VariableAccessError::DuplicateField("delete names"));
                }
                request.names = decode_names(field.value, limits)?;
                seen_names = true;
            }
            DELETE_DOMAIN => {
                if seen_domain {
                    return Err(VariableAccessError::DuplicateField("delete domain"));
                }
                validate_identifier(field.value, limits)?;
                request.domain = Some(field.value);
                seen_domain = true;
            }
            _ => {
                return Err(VariableAccessError::UnexpectedTag {
                    expected: DELETE_SCOPE,
                    actual: field.tag,
                });
            }
        }
        fields = rest;
    }
    Ok((pdu.invoke_id, request))
}
pub(crate) fn encode_delete_response(
    id: u32,
    response: DeleteNamedVariableListResponse,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_confirmed_with(
        RESPONSE,
        id,
        DELETE_NAMED_VARIABLE_LIST,
        |writer| {
            writer.integer(NUMBER_MATCHED, i64::from(response.number_matched))?;
            writer.integer(NUMBER_DELETED, i64::from(response.number_deleted))?;
            Ok(())
        },
        writer,
    )
}
/// Encode unsigned Delete response counters into caller output atomically.
/// # Errors
/// Output capacity or encoded size overflow.
pub fn encode_delete_named_variable_list_response_into(
    id: u32,
    response: DeleteNamedVariableListResponse,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_delete_response(id, response, writer)
    })
}
