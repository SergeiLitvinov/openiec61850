//! Bounded GetVariableAccessAttributes, name-based resolved-type profile.
//!
//! ISO 9506-2:2003 14.9; type tree cross-checked against ISO 9506-1:2000 14.2.
//! IEC 61850 UTC-time extension is provisional. Address, named-type references,
//! ACL/meaning extensions and packed types are outside this profile.
#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
mod borrowed;
mod selected_value;
pub(crate) use selected_value::path_exists;
mod value;
use super::{ObjectName, VariableAccessError, VariableAccessLimits, decode_object_name};
use crate::confirmed::{ConfirmedPdu, decode_confirmed_request, decode_confirmed_response};
pub use borrowed::*;
use openiec61850_ber::{Class, Tag, decode_i64, decode_tlv};

type Result<T> = core::result::Result<T, VariableAccessError>;
const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const fn tag(number: u32, constructed: bool) -> Tag {
    Tag::new(Class::ContextSpecific, constructed, number)
}
fn invalid() -> VariableAccessError {
    VariableAccessError::MissingField("supported resolved type description")
}
/// Limits apply before allocation. Array length is metadata, never expanded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TypeLimits {
    /// Maximum complete service PDU or standalone type bytes.
    pub max_pdu_size: usize,
    /// Maximum type-tree depth, root at one; hard ceiling 64.
    pub max_depth: usize,
    /// Maximum total type nodes, including array element schemas.
    pub max_nodes: usize,
    /// Maximum name bytes.
    pub max_identifier_length: usize,
}
impl Default for TypeLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 65_536,
            max_depth: 32,
            max_nodes: 1024,
            max_identifier_length: 256,
        }
    }
}
impl TypeLimits {
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            max_pdu_size: self.max_pdu_size.min(other.max_pdu_size),
            max_depth: self.max_depth.min(other.max_depth),
            max_nodes: self.max_nodes.min(other.max_nodes),
            max_identifier_length: self.max_identifier_length.min(other.max_identifier_length),
        }
    }
    fn check(self, len: usize) -> Result<()> {
        if self.max_depth == 0
            || self.max_depth > 64
            || self.max_nodes == 0
            || self.max_identifier_length == 0
        {
            return Err(invalid());
        }
        if len > self.max_pdu_size {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: "type bytes",
                limit: self.max_pdu_size,
            });
        }
        Ok(())
    }
    fn names(self) -> VariableAccessLimits {
        VariableAccessLimits {
            max_identifier_length: self.max_identifier_length,
            ..VariableAccessLimits::default()
        }
    }
}
/// Owned resolved MMS type. Signed string sizes retain fixed/max-length semantics.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypeDescription {
    /// Homogeneous array; the element schema is stored once.
    Array {
        /// Advertised element count.
        count: u32,
        /// Resolved element type.
        element: Box<Self>,
    },
    /// Ordered, nonempty structure.
    Structure(Vec<TypeComponent>),
    /// Boolean.
    Boolean,
    /// Fixed (positive) or maximum (negative) bit count; zero describes an empty value.
    BitString(i32),
    /// Signed integer precision in bits.
    Integer(u8),
    /// Unsigned integer precision in bits.
    Unsigned(u8),
    /// Floating point format.
    FloatingPoint {
        /// Total bits including sign, exponent and fraction.
        format_width: u8,
        /// Exponent bits.
        exponent_width: u8,
    },
    /// Fixed or maximum octet count.
    OctetString(i32),
    /// Fixed or maximum visible character count.
    VisibleString(i32),
    /// UTF-8 MMSString, fixed or maximum Unicode scalar count.
    MmsString(i32),
    /// GeneralizedTime.
    GeneralizedTime,
    /// Binary time: true includes the date.
    BinaryTime(bool),
    /// Decimal digit precision.
    Bcd(u8),
    /// ASN.1 object identifier.
    ObjectIdentifier,
    /// IEC 61850 eight-octet UTC time.
    UtcTime,
}
/// One named or unnamed structure component.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeComponent {
    /// Optional component name, unique within its structure.
    pub name: Option<Vec<u8>>,
    /// Resolved component type.
    pub description: TypeDescription,
}
/// Owned access attributes; this profile omits optional address/ACL/meaning.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct VariableAttributes {
    /// Whether the variable is deletable.
    pub deletable: bool,
    /// Resolved type tree.
    pub description: TypeDescription,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for VariableAttributes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VariableAttributes")
            .field("deletable", &self.deletable)
            .finish_non_exhaustive()
    }
}
fn take<'a>(input: &mut &'a [u8], expected: Tag) -> Result<&'a [u8]> {
    let (value, rest) = decode_tlv(input)?;
    if value.tag != expected {
        return Err(invalid());
    }
    *input = rest;
    Ok(value.value)
}
fn boolean(bytes: &[u8]) -> Result<bool> {
    match bytes {
        [value] => Ok(*value != 0),
        _ => Err(invalid()),
    }
}
fn number(bytes: &[u8]) -> Result<i64> {
    Ok(decode_i64(bytes)?)
}
fn claim(limits: TypeLimits, depth: usize, nodes: &mut usize) -> Result<()> {
    if depth > limits.max_depth {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "type depth",
            limit: limits.max_depth,
        });
    }
    if *nodes >= limits.max_nodes {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "type nodes",
            limit: limits.max_nodes,
        });
    }
    *nodes += 1;
    Ok(())
}
fn identifier(value: &[u8], limits: TypeLimits) -> Result<()> {
    if value.is_empty() || !value.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err(invalid());
    }
    if value.len() > limits.max_identifier_length {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "type name bytes",
            limit: limits.max_identifier_length,
        });
    }
    Ok(())
}
fn unpacked(fields: &mut &[u8]) -> Result<()> {
    if fields.first() == Some(&0x80) && boolean(take(fields, tag(0, false))?)? {
        return Err(VariableAccessError::UnsupportedRepresentation(
            "packed type",
        ));
    }
    Ok(())
}
/// Decode a resolved type into owned containers after shared full validation.
/// # Errors
/// Malformed, unsupported, duplicate-name or over-limit trees.
#[cfg(feature = "alloc")]
pub fn decode_type(input: &[u8], limits: TypeLimits) -> Result<TypeDescription> {
    Ok(decode_type_borrowed(input, limits)?.to_owned())
}
/// Append a canonical type through the shared caller-memory codec atomically.
/// # Errors
/// Invalid type or exceeded quotas without changing output.
#[cfg(feature = "alloc")]
pub fn encode_type(
    value: &TypeDescription,
    limits: TypeLimits,
    output: &mut Vec<u8>,
) -> Result<()> {
    crate::writer::append(output, |writer| {
        borrowed::encode_tree(BorrowedType::from_owned(value), limits, writer)
    })
}
fn service(pdu: ConfirmedPdu<'_>, limits: TypeLimits) -> Result<(u32, &[u8])> {
    limits.check(0)?;
    if pdu.service.tag_number != 6 || !pdu.service.constructed {
        return Err(invalid());
    }
    Ok((pdu.invoke_id, pdu.service.contents))
}
/// Encode a name-based GetVariableAccessAttributes request atomically.
///
/// # Errors
/// Rejects invalid names or resource limits.
#[cfg(feature = "alloc")]
pub fn encode_request(
    id: u32,
    name: ObjectName<'_>,
    limits: TypeLimits,
    output: &mut Vec<u8>,
) -> Result<()> {
    encode_bounded_request(id, name, limits, usize::MAX, output)
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_request(
    id: u32,
    name: ObjectName<'_>,
    limits: TypeLimits,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<()> {
    crate::writer::append_bounded(output, maximum, |writer| {
        borrowed::encode_name_request(id, name, limits, writer)
    })
}
/// Decode a name-based request.
///
/// # Errors
/// Rejects malformed PDUs, address requests and resource limits.
pub fn decode_request(input: &[u8], limits: TypeLimits) -> Result<(u32, ObjectName<'_>)> {
    limits.check(input.len())?;
    let (id, mut fields) = service(
        decode_confirmed_request(input).map_err(VariableAccessError::Confirmed)?,
        limits,
    )?;
    let name = decode_object_name(take(&mut fields, tag(0, true))?, limits.names())?;
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok((id, name))
}
/// Encode attributes atomically.
///
/// # Errors
/// Rejects invalid type trees or resource limits.
#[cfg(feature = "alloc")]
pub fn encode_response(
    id: u32,
    attributes: &VariableAttributes,
    limits: TypeLimits,
    output: &mut Vec<u8>,
) -> Result<()> {
    let value = BorrowedVariableAttributes {
        deletable: attributes.deletable,
        description: BorrowedType::from_owned(&attributes.description),
    };
    let prepared = borrowed::PreparedAttributes::new(id, value, limits)?;
    crate::writer::append(output, |writer| prepared.write(writer))
}
/// Decode owned attributes after shared complete response/tree validation.
/// # Errors
/// Malformed, unsupported or over-limit responses.
#[cfg(feature = "alloc")]
pub fn decode_response(input: &[u8], limits: TypeLimits) -> Result<(u32, VariableAttributes)> {
    let (id, value) = decode_response_borrowed(input, limits)?;
    Ok((
        id,
        VariableAttributes {
            deletable: value.deletable,
            description: value.description.to_owned(),
        },
    ))
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    #[test]
    fn fixed_vectors_and_ber_boolean() {
        let limits = TypeLimits::default();
        let mut wire = Vec::new();
        encode_request(1, ObjectName::VmdSpecific(b"x"), limits, &mut wire).unwrap();
        assert_eq!(wire, [0xa0, 10, 2, 1, 1, 0xa6, 5, 0xa0, 3, 0x80, 1, b'x']);
        assert_eq!(
            decode_request(&wire, limits).unwrap(),
            (1, ObjectName::VmdSpecific(b"x"))
        );
        wire.clear();
        let attributes = VariableAttributes {
            deletable: false,
            description: TypeDescription::Boolean,
        };
        encode_response(1, &attributes, limits, &mut wire).unwrap();
        assert_eq!(
            wire,
            [0xa1, 12, 2, 1, 1, 0xa6, 7, 0x80, 1, 0, 0xa2, 2, 0x83, 0]
        );
        assert_eq!(decode_response(&wire, limits).unwrap(), (1, attributes));
        wire[9] = 1;
        assert!(decode_response(&wire, limits).unwrap().1.deletable);
        for end in 0..wire.len() {
            assert!(decode_response(&wire[..end], limits).is_err());
        }
        wire.push(0);
        assert!(decode_response(&wire, limits).is_err());
    }
    #[test]
    fn recursive_types_and_resource_limits_are_atomic() {
        let limits = TypeLimits::default();
        let kind = TypeDescription::Structure(vec![TypeComponent {
            name: Some(b"values".to_vec()),
            description: TypeDescription::Array {
                count: u32::MAX,
                element: Box::new(TypeDescription::Unsigned(32)),
            },
        }]);
        let mut wire = Vec::new();
        encode_type(&kind, limits, &mut wire).unwrap();
        assert_eq!(decode_type(&wire, limits).unwrap(), kind);
        for restricted in [
            TypeLimits {
                max_depth: 2,
                ..limits
            },
            TypeLimits {
                max_nodes: 2,
                ..limits
            },
            TypeLimits {
                max_identifier_length: 5,
                ..limits
            },
            TypeLimits {
                max_pdu_size: wire.len() - 1,
                ..limits
            },
            TypeLimits {
                max_depth: 65,
                ..limits
            },
        ] {
            assert!(decode_type(&wire, restricted).is_err());
            let mut sentinel = vec![7];
            assert!(encode_type(&kind, restricted, &mut sentinel).is_err());
            assert_eq!(sentinel, [7]);
        }
        // Invalid declaration must not append even after its complete encoding was built.
        for invalid_kind in [
            TypeDescription::Integer(0),
            TypeDescription::Structure(vec![]),
            TypeDescription::Structure(vec![
                TypeComponent {
                    name: Some(b"x".to_vec()),
                    description: TypeDescription::Boolean,
                },
                TypeComponent {
                    name: Some(b"x".to_vec()),
                    description: TypeDescription::Integer(32),
                },
            ]),
        ] {
            let mut sentinel = vec![7];
            assert!(encode_type(&invalid_kind, limits, &mut sentinel).is_err());
            assert_eq!(sentinel, [7]);
        }
    }
    #[test]
    fn primitive_widths_signed_sizes_and_unsupported_fields() {
        let limits = TypeLimits::default();
        for wire in [
            vec![0x85, 2, 0, 0xff],
            vec![0x86, 1, 32],
            vec![0x84, 1, 13],
            vec![0x89, 2, 0xff, 0x7f],
            vec![0x8a, 2, 0xff, 1],
            vec![0xa7, 6, 2, 1, 32, 2, 1, 8],
            vec![0x8b, 0],
            vec![0x8c, 1, 0xff],
            vec![0x8d, 1, 4],
            vec![0x8f, 0],
            vec![0x91, 0],
        ] {
            let kind = decode_type(&wire, limits).unwrap();
            let mut encoded = Vec::new();
            encode_type(&kind, limits, &mut encoded).unwrap();
            assert_eq!(encoded, wire);
        }
        for wire in [
            vec![0x83, 1, 0],
            vec![0x85, 1, 0],
            vec![0x85, 1, 0xff],
            vec![0x85, 2, 1, 0],
            vec![0xa7, 6, 2, 1, 8, 2, 1, 8],
            vec![0xa0, 3, 0x80, 1, b'x'], // unresolved named type
            vec![0xa1, 10, 0x80, 1, 1, 0x81, 1, 1, 0xa2, 2, 0x83, 0], // packed
        ] {
            assert!(decode_type(&wire, limits).is_err(), "{wire:x?}");
        }
        let unpacked = [0xa1, 10, 0x80, 1, 0, 0x81, 1, 1, 0xa2, 2, 0x83, 0];
        assert!(decode_type(&unpacked, limits).is_ok());
    }
}
