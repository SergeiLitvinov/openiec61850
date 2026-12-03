//! Caller-memory resolved type trees and shared canonical codecs.
#[cfg(feature = "alloc")]
use super::{Box, TypeComponent, TypeDescription};
use super::{
    Class, INTEGER, ObjectName, Result, SEQUENCE, Tag, TypeLimits, boolean, claim,
    decode_confirmed_response, decode_tlv, identifier, invalid, number, service, tag, take,
    unpacked,
};
use crate::variable_access::VariableAccessError;
use crate::writer::{Writer, encode_into, measured};
use core::iter::FusedIterator;

/// Borrowed type tree from application nodes or validated immutable wire storage.
/// ```
/// use openiec61850_mms::variable_access::type_description::*;
/// let element = BorrowedTypeDescription::Unsigned(32);
/// let array = BorrowedTypeDescription::Array {
///     count: 4, element: BorrowedType::from_node(&element),
/// };
/// let mut output = [0; 64];
/// let limits = TypeLimits::default();
/// let length = encode_type_into(BorrowedType::from_node(&array), limits, &mut output)?;
/// let decoded = decode_type_borrowed(&output[..length], limits)?;
/// assert_eq!(decoded.node(), array);
/// # Ok::<(), openiec61850_mms::variable_access::VariableAccessError>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct BorrowedType<'a>(TypeSource<'a>);
#[derive(Clone, Copy, Debug)]
enum TypeSource<'a> {
    Node(&'a BorrowedTypeDescription<'a>),
    Wire(&'a [u8], TypeLimits),
    #[cfg(feature = "alloc")]
    Owned(&'a TypeDescription),
}
/// Allocation-free resolved type node. Arrays retain their element schema once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedTypeDescription<'a> {
    /// Homogeneous array with an advertised count and one element schema.
    Array {
        /// Advertised element count, never expanded.
        count: u32,
        /// Borrowed element schema.
        element: BorrowedType<'a>,
    },
    /// Nonempty ordered structure.
    Structure(BorrowedTypeComponents<'a>),
    /// Boolean.
    Boolean,
    /// Fixed or maximum bit count.
    BitString(i32),
    /// Signed integer precision.
    Integer(u8),
    /// Unsigned integer precision.
    Unsigned(u8),
    /// Floating-point format.
    FloatingPoint {
        /// Total bit width.
        format_width: u8,
        /// Exponent bit width.
        exponent_width: u8,
    },
    /// Fixed or maximum octet count.
    OctetString(i32),
    /// Fixed or maximum visible character count.
    VisibleString(i32),
    /// Fixed or maximum Unicode scalar count.
    MmsString(i32),
    /// GeneralizedTime.
    GeneralizedTime,
    /// Binary time; true includes date.
    BinaryTime(bool),
    /// Decimal precision.
    Bcd(u8),
    /// ASN.1 object identifier.
    ObjectIdentifier,
    /// Provisional IEC UTC-time extension.
    UtcTime,
}
/// One named or unnamed structure component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedTypeComponent<'a> {
    /// Optional component name, unique within the structure.
    pub name: Option<&'a [u8]>,
    /// Borrowed component schema.
    pub description: BorrowedType<'a>,
}
#[derive(Clone, Copy, Debug)]
enum ComponentSource<'a> {
    Generated(&'a dyn GeneratedTypeComponents, usize),
    Slice(&'a [BorrowedTypeComponent<'a>]),
    Wire(&'a [u8], TypeLimits),
    #[cfg(feature = "alloc")]
    Owned(&'a [TypeComponent]),
}
// Internal immutable schema views only; never application callbacks during encoding.
pub(crate) trait GeneratedTypeComponents: core::fmt::Debug {
    fn get(&self, index: usize) -> BorrowedTypeComponent<'_>;
}
/// Structure components backed by caller slices or validated immutable bytes.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedTypeComponents<'a> {
    source: ComponentSource<'a>,
    count: usize,
}
impl<'a> BorrowedTypeComponents<'a> {
    pub(crate) fn generated(source: &'a dyn GeneratedTypeComponents, count: usize) -> Self {
        Self {
            source: ComponentSource::Generated(source, 0),
            count,
        }
    }
    /// Reference application components; encoding validates names and the whole tree.
    pub const fn from_slice(components: &'a [BorrowedTypeComponent<'a>]) -> Self {
        Self {
            source: ComponentSource::Slice(components),
            count: components.len(),
        }
    }
    /// Immediate component count.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether this structure is empty.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused component traversal; incoming trees are fully validated.
    pub const fn iter(self) -> BorrowedTypeComponentIter<'a> {
        BorrowedTypeComponentIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
/// Exact-size, fused component iterator over application or immutable wire storage.
#[derive(Clone, Debug)]
pub struct BorrowedTypeComponentIter<'a> {
    source: ComponentSource<'a>,
    remaining: usize,
}
impl<'a> Iterator for BorrowedTypeComponentIter<'a> {
    type Item = BorrowedTypeComponent<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let result = match self.source {
            ComponentSource::Generated(source, index) => {
                self.source = ComponentSource::Generated(source, index + 1);
                source.get(index)
            }
            ComponentSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ComponentSource::Slice(rest);
                *value
            }
            ComponentSource::Wire(bytes, limits) => {
                let (value, rest) = component(bytes, limits).expect("validated type component");
                self.source = ComponentSource::Wire(rest, limits);
                value
            }
            #[cfg(feature = "alloc")]
            ComponentSource::Owned(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ComponentSource::Owned(rest);
                BorrowedTypeComponent {
                    name: value.name.as_deref(),
                    description: BorrowedType::from_owned(&value.description),
                }
            }
        };
        self.remaining -= 1;
        Some(result)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedTypeComponentIter<'_> {}
impl FusedIterator for BorrowedTypeComponentIter<'_> {}
impl PartialEq for BorrowedType<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.node() == other.node()
    }
}
impl Eq for BorrowedType<'_> {}
impl PartialEq for BorrowedTypeComponents<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedTypeComponents<'_> {}
impl<'a> BorrowedType<'a> {
    /// Reference an application node; encode validates the complete tree.
    pub const fn from_node(node: &'a BorrowedTypeDescription<'a>) -> Self {
        Self(TypeSource::Node(node))
    }
    #[cfg(feature = "alloc")]
    /// Borrow an owned schema without copying or re-encoding its type tree.
    pub const fn from_owned(node: &'a TypeDescription) -> Self {
        Self(TypeSource::Owned(node))
    }
    /// Borrow this immediate node. Decoded trees have passed whole-tree validation.
    /// # Panics
    /// Only if the internal immutable wire invariant is violated.
    pub fn node(self) -> BorrowedTypeDescription<'a> {
        match self.0 {
            TypeSource::Node(node) => *node,
            TypeSource::Wire(bytes, limits) => shallow(bytes, limits).expect("validated type tree"),
            #[cfg(feature = "alloc")]
            TypeSource::Owned(node) => match node {
                TypeDescription::Array { count, element } => BorrowedTypeDescription::Array {
                    count: *count,
                    element: Self::from_owned(element),
                },
                TypeDescription::Structure(values) => {
                    BorrowedTypeDescription::Structure(BorrowedTypeComponents {
                        source: ComponentSource::Owned(values),
                        count: values.len(),
                    })
                }
                TypeDescription::Boolean => BorrowedTypeDescription::Boolean,
                TypeDescription::BitString(x) => BorrowedTypeDescription::BitString(*x),
                TypeDescription::Integer(x) => BorrowedTypeDescription::Integer(*x),
                TypeDescription::Unsigned(x) => BorrowedTypeDescription::Unsigned(*x),
                TypeDescription::FloatingPoint {
                    format_width,
                    exponent_width,
                } => BorrowedTypeDescription::FloatingPoint {
                    format_width: *format_width,
                    exponent_width: *exponent_width,
                },
                TypeDescription::OctetString(x) => BorrowedTypeDescription::OctetString(*x),
                TypeDescription::VisibleString(x) => BorrowedTypeDescription::VisibleString(*x),
                TypeDescription::MmsString(x) => BorrowedTypeDescription::MmsString(*x),
                TypeDescription::GeneralizedTime => BorrowedTypeDescription::GeneralizedTime,
                TypeDescription::BinaryTime(x) => BorrowedTypeDescription::BinaryTime(*x),
                TypeDescription::Bcd(x) => BorrowedTypeDescription::Bcd(*x),
                TypeDescription::ObjectIdentifier => BorrowedTypeDescription::ObjectIdentifier,
                TypeDescription::UtcTime => BorrowedTypeDescription::UtcTime,
            },
        }
    }
    #[cfg(feature = "alloc")]
    pub(super) fn to_owned(self) -> TypeDescription {
        match self.node() {
            BorrowedTypeDescription::Array { count, element } => TypeDescription::Array {
                count,
                element: Box::new(element.to_owned()),
            },
            BorrowedTypeDescription::Structure(values) => TypeDescription::Structure(
                values
                    .iter()
                    .map(|value| TypeComponent {
                        name: value.name.map(<[u8]>::to_vec),
                        description: value.description.to_owned(),
                    })
                    .collect(),
            ),
            BorrowedTypeDescription::Boolean => TypeDescription::Boolean,
            BorrowedTypeDescription::BitString(x) => TypeDescription::BitString(x),
            BorrowedTypeDescription::Integer(x) => TypeDescription::Integer(x),
            BorrowedTypeDescription::Unsigned(x) => TypeDescription::Unsigned(x),
            BorrowedTypeDescription::FloatingPoint {
                format_width,
                exponent_width,
            } => TypeDescription::FloatingPoint {
                format_width,
                exponent_width,
            },
            BorrowedTypeDescription::OctetString(x) => TypeDescription::OctetString(x),
            BorrowedTypeDescription::VisibleString(x) => TypeDescription::VisibleString(x),
            BorrowedTypeDescription::MmsString(x) => TypeDescription::MmsString(x),
            BorrowedTypeDescription::GeneralizedTime => TypeDescription::GeneralizedTime,
            BorrowedTypeDescription::BinaryTime(x) => TypeDescription::BinaryTime(x),
            BorrowedTypeDescription::Bcd(x) => TypeDescription::Bcd(x),
            BorrowedTypeDescription::ObjectIdentifier => TypeDescription::ObjectIdentifier,
            BorrowedTypeDescription::UtcTime => TypeDescription::UtcTime,
        }
    }
}
fn component(input: &[u8], limits: TypeLimits) -> Result<(BorrowedTypeComponent<'_>, &[u8])> {
    let mut rest = input;
    let mut fields = take(&mut rest, SEQUENCE)?;
    let name = if fields.first() == Some(&0x80) {
        let name = take(&mut fields, tag(0, false))?;
        identifier(name, limits)?;
        Some(name)
    } else {
        None
    };
    let description = BorrowedType(TypeSource::Wire(take(&mut fields, tag(1, true))?, limits));
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok((BorrowedTypeComponent { name, description }, rest))
}
fn shallow(input: &[u8], limits: TypeLimits) -> Result<BorrowedTypeDescription<'_>> {
    let (value, rest) = decode_tlv(input)?;
    if !rest.is_empty() || value.tag.class != Class::ContextSpecific {
        return Err(invalid());
    }
    let mut fields = value.value;
    let result = match (value.tag.number, value.tag.constructed) {
        (1, true) => {
            unpacked(&mut fields)?;
            let count =
                u32::try_from(number(take(&mut fields, tag(1, false))?)?).map_err(|_| invalid())?;
            let element = BorrowedType(TypeSource::Wire(take(&mut fields, tag(2, true))?, limits));
            BorrowedTypeDescription::Array { count, element }
        }
        (2, true) => {
            unpacked(&mut fields)?;
            let bytes = take(&mut fields, tag(1, true))?;
            let mut rest = bytes;
            let mut count = 0;
            while !rest.is_empty() {
                if count >= limits.max_nodes {
                    return Err(VariableAccessError::ResourceLimitExceeded {
                        resource: "type nodes",
                        limit: limits.max_nodes,
                    });
                }
                rest = component(rest, limits)?.1;
                count += 1;
            }
            BorrowedTypeDescription::Structure(BorrowedTypeComponents {
                source: ComponentSource::Wire(bytes, limits),
                count,
            })
        }
        (7, true) => {
            let format_width =
                u8::try_from(number(take(&mut fields, INTEGER)?)?).map_err(|_| invalid())?;
            let exponent_width =
                u8::try_from(number(take(&mut fields, INTEGER)?)?).map_err(|_| invalid())?;
            BorrowedTypeDescription::FloatingPoint {
                format_width,
                exponent_width,
            }
        }
        (3 | 11 | 15 | 17, false) if fields.is_empty() => match value.tag.number {
            3 => BorrowedTypeDescription::Boolean,
            11 => BorrowedTypeDescription::GeneralizedTime,
            15 => BorrowedTypeDescription::ObjectIdentifier,
            _ => BorrowedTypeDescription::UtcTime,
        },
        (4 | 9 | 10 | 16, false) => {
            let size = i32::try_from(number(fields)?).map_err(|_| invalid())?;
            fields = &[];
            match value.tag.number {
                4 => BorrowedTypeDescription::BitString(size),
                9 => BorrowedTypeDescription::OctetString(size),
                10 => BorrowedTypeDescription::VisibleString(size),
                _ => BorrowedTypeDescription::MmsString(size),
            }
        }
        (5 | 6 | 13, false) => {
            let width = u8::try_from(number(fields)?).map_err(|_| invalid())?;
            fields = &[];
            match value.tag.number {
                5 => BorrowedTypeDescription::Integer(width),
                6 => BorrowedTypeDescription::Unsigned(width),
                _ => BorrowedTypeDescription::Bcd(width),
            }
        }
        (12, false) => {
            let date = boolean(fields)?;
            fields = &[];
            BorrowedTypeDescription::BinaryTime(date)
        }
        _ => return Err(invalid()),
    };
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok(result)
}
fn validate(
    value: BorrowedType<'_>,
    limits: TypeLimits,
    depth: usize,
    nodes: &mut usize,
) -> Result<()> {
    claim(limits, depth, nodes)?;
    let node = match value.0 {
        TypeSource::Wire(bytes, _) => shallow(bytes, limits)?,
        TypeSource::Node(node) => *node,
        #[cfg(feature = "alloc")]
        TypeSource::Owned(_) => value.node(),
    };
    match node {
        BorrowedTypeDescription::Array { element, .. } => {
            validate(element, limits, depth + 1, nodes)?;
        }
        BorrowedTypeDescription::Structure(values) => {
            if values.is_empty() {
                return Err(invalid());
            }
            for (index, component) in values.iter().enumerate() {
                if let Some(name) = component.name {
                    identifier(name, limits)?;
                    if values
                        .iter()
                        .take(index)
                        .any(|previous| previous.name == Some(name))
                    {
                        return Err(VariableAccessError::DuplicateTypeComponent);
                    }
                }
                validate(component.description, limits, depth + 1, nodes)?;
            }
        }
        BorrowedTypeDescription::Integer(0)
        | BorrowedTypeDescription::Unsigned(0)
        | BorrowedTypeDescription::Bcd(0) => return Err(invalid()),
        BorrowedTypeDescription::FloatingPoint {
            format_width,
            exponent_width,
        } if exponent_width == 0 || u16::from(exponent_width) + 1 >= u16::from(format_width) => {
            return Err(invalid());
        }
        _ => {}
    }
    Ok(())
}
/// Validate a complete resolved type and expose an immutable view without allocations.
/// # Errors
/// Unsupported types, malformed/duplicate names or exceeded depth/node/byte quotas.
pub fn decode_type_borrowed(input: &[u8], limits: TypeLimits) -> Result<BorrowedType<'_>> {
    limits.check(input.len())?;
    let value = BorrowedType(TypeSource::Wire(input, limits));
    validate(value, limits, 1, &mut 0)?;
    Ok(value)
}
fn type_tag(node: BorrowedTypeDescription<'_>) -> Tag {
    let (number, constructed) = match node {
        BorrowedTypeDescription::Array { .. } => (1, true),
        BorrowedTypeDescription::Structure(_) => (2, true),
        BorrowedTypeDescription::Boolean => (3, false),
        BorrowedTypeDescription::BitString(_) => (4, false),
        BorrowedTypeDescription::Integer(_) => (5, false),
        BorrowedTypeDescription::Unsigned(_) => (6, false),
        BorrowedTypeDescription::FloatingPoint { .. } => (7, true),
        BorrowedTypeDescription::OctetString(_) => (9, false),
        BorrowedTypeDescription::VisibleString(_) => (10, false),
        BorrowedTypeDescription::GeneralizedTime => (11, false),
        BorrowedTypeDescription::BinaryTime(_) => (12, false),
        BorrowedTypeDescription::Bcd(_) => (13, false),
        BorrowedTypeDescription::ObjectIdentifier => (15, false),
        BorrowedTypeDescription::MmsString(_) => (16, false),
        BorrowedTypeDescription::UtcTime => (17, false),
    };
    tag(number, constructed)
}
fn add(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right)
        .ok_or(openiec61850_ber::SliceEncodeError::SizeOverflow.into())
}
fn wrapped(tag: Tag, size: usize) -> Result<usize> {
    Ok(openiec61850_ber::encoded_tlv_len(tag, size)?)
}
fn integer_size(value: i64) -> Result<usize> {
    Ok(openiec61850_ber::encode_i64_into(value, &mut [0; 8])?)
}
fn component_contents_size(component: BorrowedTypeComponent<'_>) -> Result<usize> {
    let name = component
        .name
        .map_or(Ok(0), |name| wrapped(tag(0, false), name.len()))?;
    add(
        name,
        wrapped(tag(1, true), type_size(component.description)?)?,
    )
}
fn components_size(values: BorrowedTypeComponents<'_>) -> Result<usize> {
    let mut size = 0;
    for component in values.iter() {
        size = add(
            size,
            wrapped(SEQUENCE, component_contents_size(component)?)?,
        )?;
    }
    Ok(size)
}
fn contents_size(node: BorrowedTypeDescription<'_>) -> Result<usize> {
    match node {
        BorrowedTypeDescription::Array { count, element } => add(
            wrapped(tag(1, false), integer_size(i64::from(count))?)?,
            wrapped(tag(2, true), type_size(element)?)?,
        ),
        BorrowedTypeDescription::Structure(values) => {
            wrapped(tag(1, true), components_size(values)?)
        }
        BorrowedTypeDescription::FloatingPoint {
            format_width,
            exponent_width,
        } => add(
            wrapped(INTEGER, integer_size(i64::from(format_width))?)?,
            wrapped(INTEGER, integer_size(i64::from(exponent_width))?)?,
        ),
        BorrowedTypeDescription::BinaryTime(_) => Ok(1),
        BorrowedTypeDescription::BitString(x)
        | BorrowedTypeDescription::OctetString(x)
        | BorrowedTypeDescription::VisibleString(x)
        | BorrowedTypeDescription::MmsString(x) => integer_size(i64::from(x)),
        BorrowedTypeDescription::Integer(x)
        | BorrowedTypeDescription::Unsigned(x)
        | BorrowedTypeDescription::Bcd(x) => integer_size(i64::from(x)),
        _ => Ok(0),
    }
}
fn type_size(value: BorrowedType<'_>) -> Result<usize> {
    let node = value.node();
    wrapped(type_tag(node), contents_size(node)?)
}
fn emit(value: BorrowedType<'_>, writer: &mut Writer<'_>) -> Result<()> {
    let node = value.node();
    writer.header(type_tag(node), contents_size(node)?)?;
    match node {
        BorrowedTypeDescription::Array { count, element } => {
            writer.integer(tag(1, false), i64::from(count))?;
            writer.header(tag(2, true), type_size(element)?)?;
            emit(element, writer)?;
        }
        BorrowedTypeDescription::Structure(values) => {
            writer.header(tag(1, true), components_size(values)?)?;
            for component in values.iter() {
                writer.header(SEQUENCE, component_contents_size(component)?)?;
                if let Some(name) = component.name {
                    writer.header(tag(0, false), name.len())?;
                    writer.raw(name)?;
                }
                writer.header(tag(1, true), type_size(component.description)?)?;
                emit(component.description, writer)?;
            }
        }
        BorrowedTypeDescription::FloatingPoint {
            format_width,
            exponent_width,
        } => {
            writer.integer(INTEGER, i64::from(format_width))?;
            writer.integer(INTEGER, i64::from(exponent_width))?;
        }
        BorrowedTypeDescription::BinaryTime(date) => writer.raw(&[if date { 0xff } else { 0 }])?,
        BorrowedTypeDescription::BitString(x)
        | BorrowedTypeDescription::OctetString(x)
        | BorrowedTypeDescription::VisibleString(x)
        | BorrowedTypeDescription::MmsString(x) => {
            let mut bytes = [0; 8];
            let length = openiec61850_ber::encode_i64_into(i64::from(x), &mut bytes)?;
            writer.raw(&bytes[..length])?;
        }
        BorrowedTypeDescription::Integer(x)
        | BorrowedTypeDescription::Unsigned(x)
        | BorrowedTypeDescription::Bcd(x) => {
            let mut bytes = [0; 8];
            let length = openiec61850_ber::encode_i64_into(i64::from(x), &mut bytes)?;
            writer.raw(&bytes[..length])?;
        }
        _ => {}
    }
    Ok(())
}
#[cfg(feature = "alloc")]
pub(super) fn encode_tree(
    value: BorrowedType<'_>,
    limits: TypeLimits,
    writer: &mut Writer<'_>,
) -> Result<()> {
    validate_tree(value, limits)?;
    emit(value, writer)
}
pub(super) fn validate_tree(value: BorrowedType<'_>, limits: TypeLimits) -> Result<()> {
    limits.check(0)?;
    validate(value, limits, 1, &mut 0)?;
    limits.check(type_size(value)?)?;
    Ok(())
}
/// Canonically encode a complete borrowed type into caller output atomically.
/// # Errors
/// Invalid trees, depth/node/byte quotas, encoded size overflow or output capacity.
pub fn encode_type_into(
    value: BorrowedType<'_>,
    limits: TypeLimits,
    output: &mut [u8],
) -> Result<usize> {
    validate_tree(value, limits)?;
    encode_into(output, |writer| emit(value, writer))
}
/// Allocation-free variable attributes, omitting address/ACL/meaning extensions.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedVariableAttributes<'a> {
    /// Whether the variable is deletable.
    pub deletable: bool,
    /// Validated incoming or application-provided resolved type.
    pub description: BorrowedType<'a>,
}

impl core::fmt::Debug for BorrowedVariableAttributes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedVariableAttributes")
            .field("deletable", &self.deletable)
            .finish_non_exhaustive()
    }
}
/// Decode variable attributes with complete tree validation before exposing views.
/// # Errors
/// Wrong envelope/service, unsupported fields/type or exceeded quotas.
pub fn decode_response_borrowed(
    input: &[u8],
    limits: TypeLimits,
) -> Result<(u32, BorrowedVariableAttributes<'_>)> {
    limits.check(input.len())?;
    let (id, mut fields) = service(decode_confirmed_response(input)?, limits)?;
    let deletable = boolean(take(&mut fields, tag(0, false))?)?;
    let description = decode_type_borrowed(take(&mut fields, tag(2, true))?, limits)?;
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok((
        id,
        BorrowedVariableAttributes {
            deletable,
            description,
        },
    ))
}
pub(crate) fn encode_attributes(
    id: u32,
    value: BorrowedVariableAttributes<'_>,
    limits: TypeLimits,
    writer: &mut Writer<'_>,
) -> Result<()> {
    PreparedAttributes::new(id, value, limits)?.write(writer)
}

/// Request-local immutable preflight. It cannot outlive the original schema borrow
/// and is never cached across model replacement or policy calls on later requests.
pub(crate) struct PreparedAttributes<'a> {
    id: u32,
    value: BorrowedVariableAttributes<'a>,
    type_size: usize,
    payload_size: usize,
    envelope_size: usize,
    size: usize,
}
impl<'a> PreparedAttributes<'a> {
    pub(crate) fn new(
        id: u32,
        value: BorrowedVariableAttributes<'a>,
        limits: TypeLimits,
    ) -> Result<Self> {
        limits.check(0)?;
        validate(value.description, limits, 1, &mut 0)?;
        let type_size = type_size(value.description)?;
        let payload_size = add(
            wrapped(tag(0, false), 1)?,
            wrapped(tag(2, true), type_size)?,
        )?;
        let envelope_size = add(
            wrapped(INTEGER, integer_size(i64::from(id))?)?,
            wrapped(tag(6, true), payload_size)?,
        )?;
        let size = wrapped(tag(1, true), envelope_size)?;
        limits.check(size)?;
        Ok(Self {
            id,
            value,
            type_size,
            payload_size,
            envelope_size,
            size,
        })
    }
    pub(crate) fn size(&self) -> usize {
        self.size
    }
    pub(super) fn write(&self, writer: &mut Writer<'_>) -> Result<()> {
        writer.header(tag(1, true), self.envelope_size)?;
        writer.integer(INTEGER, i64::from(self.id))?;
        writer.header(tag(6, true), self.payload_size)?;
        writer.header(tag(0, false), 1)?;
        writer.raw(&[if self.value.deletable { 0xff } else { 0 }])?;
        writer.header(tag(2, true), self.type_size)?;
        emit(self.value.description, writer)
    }
    pub(crate) fn encode_into(&self, output: &mut [u8]) -> Result<usize> {
        // Keep shared atomic capacity preflight; emission never invokes policies or
        // user code, and all source trees were validated under this request's limits.
        encode_into(output, |writer| self.write(writer))
    }
}

/// Encode variable attributes atomically with explicit quotas.
/// # Errors
/// Invalid type tree, quotas, size overflow or output capacity.
pub fn encode_response_into(
    id: u32,
    value: BorrowedVariableAttributes<'_>,
    limits: TypeLimits,
    output: &mut [u8],
) -> Result<usize> {
    PreparedAttributes::new(id, value, limits)?.encode_into(output)
}
pub(crate) fn encode_name_request(
    id: u32,
    name: ObjectName<'_>,
    limits: TypeLimits,
    writer: &mut Writer<'_>,
) -> Result<()> {
    limits.check(0)?;
    let payload = |writer: &mut Writer<'_>| -> Result<()> {
        writer.tlv_with(tag(0, true), |writer| {
            super::super::borrowed::encode_object_name(name, limits.names(), writer)
        })
    };
    let envelope = |writer: &mut Writer<'_>| {
        crate::confirmed::encode_confirmed_with(tag(0, true), id, tag(6, true), payload, writer)
    };
    limits.check(measured(envelope)?)?;
    envelope(writer)
}
/// Encode name-based GetVariableAccessAttributes into caller output atomically.
/// # Errors
/// Invalid name/limits, size overflow or output capacity.
pub fn encode_request_into(
    id: u32,
    name: ObjectName<'_>,
    limits: TypeLimits,
    output: &mut [u8],
) -> Result<usize> {
    encode_into(output, |writer| {
        encode_name_request(id, name, limits, writer)
    })
}

#[cfg(test)]
mod prepared_tests {
    use super::*;
    use core::cell::Cell;

    #[derive(Debug)]
    struct Source(Cell<usize>);
    impl GeneratedTypeComponents for Source {
        fn get(&self, _: usize) -> BorrowedTypeComponent<'_> {
            self.0.set(self.0.get() + 1);
            BorrowedTypeComponent {
                name: Some(b"leaf"),
                description: BorrowedType::from_node(&BorrowedTypeDescription::Boolean),
            }
        }
    }

    #[test]
    fn nested_attributes_preflight_has_bounded_schema_visits() {
        let source = Source(Cell::new(0));
        let node =
            BorrowedTypeDescription::Structure(BorrowedTypeComponents::generated(&source, 1));
        // Immutable caller nodes; no cached lengths or heap, even for nested schemas.
        let a = BorrowedTypeDescription::Array {
            count: 2,
            element: BorrowedType::from_node(&node),
        };
        let b = BorrowedTypeDescription::Array {
            count: 2,
            element: BorrowedType::from_node(&a),
        };
        let c = BorrowedTypeDescription::Array {
            count: 2,
            element: BorrowedType::from_node(&b),
        };
        let d = BorrowedTypeDescription::Array {
            count: 2,
            element: BorrowedType::from_node(&c),
        };
        let value = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&d),
        };
        let prepared = PreparedAttributes::new(9, value, TypeLimits::default()).unwrap();
        let mut output = [0xa5; 512];
        let size = prepared.encode_into(&mut output).unwrap();
        assert_eq!(size, prepared.size());
        assert!(source.0.get() <= 64, "schema visits: {}", source.0.get());
        let (_, decoded) =
            decode_response_borrowed(&output[..size], TypeLimits::default()).unwrap();
        assert_eq!(decoded, value);
        assert!(output[size..].iter().all(|b| *b == 0xa5));
        let node = BorrowedTypeDescription::Unsigned(0);
        assert!(
            encode_response_into(
                9,
                BorrowedVariableAttributes {
                    deletable: false,
                    description: BorrowedType::from_node(&node)
                },
                TypeLimits::default(),
                &mut output
            )
            .is_err()
        );
    }

    #[test]
    fn attributes_golden_limits_and_late_invalid_component_are_atomic() {
        let boolean = BorrowedTypeDescription::Boolean;
        let value = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&boolean),
        };
        let expected = [0xa1, 12, 2, 1, 9, 0xa6, 7, 0x80, 1, 0, 0xa2, 2, 0x83, 0];
        let mut output = [0xa5; 256];
        let size = encode_response_into(9, value, TypeLimits::default(), &mut output).unwrap();
        assert_eq!(&output[..size], &expected);
        for capacity in 0..size {
            output.fill(0xa5);
            assert!(
                encode_response_into(9, value, TypeLimits::default(), &mut output[..capacity])
                    .is_err()
            );
            assert_eq!(output, [0xa5; 256]);
        }
        let invalid = BorrowedTypeDescription::Integer(0);
        for (name, child) in [
            (b"different".as_slice(), &invalid),
            (b"same".as_slice(), &boolean),
        ] {
            let fields = [
                BorrowedTypeComponent {
                    name: Some(b"same"),
                    description: value.description,
                },
                BorrowedTypeComponent {
                    name: Some(name),
                    description: BorrowedType::from_node(child),
                },
            ];
            let node =
                BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
            let attrs = BorrowedVariableAttributes {
                deletable: false,
                description: BorrowedType::from_node(&node),
            };
            assert!(encode_response_into(9, attrs, TypeLimits::default(), &mut output).is_err());
            assert_eq!(output, [0xa5; 256]);
        }
        for limits in [
            TypeLimits {
                max_pdu_size: size - 1,
                ..TypeLimits::default()
            },
            TypeLimits {
                max_nodes: 0,
                ..TypeLimits::default()
            },
        ] {
            assert!(encode_response_into(9, value, limits, &mut output).is_err());
            assert_eq!(output, [0xa5; 256]);
        }
    }
}
