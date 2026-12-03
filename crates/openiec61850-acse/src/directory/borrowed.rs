//! Complete bounded X.501 views and caller-output encoding.
use super::{DirectoryError, DirectoryLimits};
use crate::writer::{Writer, encode_into, measured};
use core::{error::Error, fmt};
use openiec61850_ber::{
    Class, ObjectIdentifierRef, SliceEncodeError, Tag, Tlv, decode_tlv, encoded_tlv_len,
};
const OID: Tag = Tag::new(Class::Universal, false, 6);
const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const SET: Tag = Tag::new(Class::Universal, true, 17);
/// Directory validation or exact caller-output capacity failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectorySliceError {
    /// Existing X.501 wire/semantic/quota error.
    Invalid(DirectoryError),
    /// Complete capacity or size overflow.
    Output(SliceEncodeError),
}
impl fmt::Display for DirectorySliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::Output(error) => error.fmt(f),
        }
    }
}
impl Error for DirectorySliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::Output(error) => Some(error),
        }
    }
}
impl From<DirectoryError> for DirectorySliceError {
    fn from(error: DirectoryError) -> Self {
        Self::Invalid(error)
    }
}
impl From<SliceEncodeError> for DirectorySliceError {
    fn from(error: SliceEncodeError) -> Self {
        Self::Output(error)
    }
}
impl From<DirectorySliceError> for DirectoryError {
    fn from(error: DirectorySliceError) -> Self {
        match error {
            DirectorySliceError::Invalid(error) => error,
            DirectorySliceError::Output(error) => Self::BerSlice(error),
        }
    }
}
fn limit(value: usize, maximum: usize, resource: &'static str) -> Result<(), DirectoryError> {
    if value <= maximum {
        Ok(())
    } else {
        Err(DirectoryError::ResourceLimit {
            resource,
            limit: maximum,
        })
    }
}
fn tag(tlv: Tlv<'_>, expected: Tag) -> Result<Tlv<'_>, DirectoryError> {
    if tlv.tag == expected {
        Ok(tlv)
    } else {
        Err(DirectoryError::UnexpectedTag {
            expected,
            actual: tlv.tag,
        })
    }
}
/// One borrowed attribute OID and complete open value TLV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedAttributeTypeAndValue<'a> {
    /// Validated OID arcs or BER contents.
    pub attribute_type: ObjectIdentifierRef<'a>,
    /// Complete type-dependent value TLV; validated by enclosing codec.
    pub value: &'a [u8],
}
#[derive(Clone, Copy)]
enum AttributeSource<'a> {
    Slice(&'a [BorrowedAttributeTypeAndValue<'a>]),
    Wire(&'a [u8], usize),
    #[cfg(feature = "alloc")]
    Owned(&'a [super::AttributeTypeAndValue<'a>]),
}
/// Attribute list in caller/received BER order. Wire sources are completely validated.
#[derive(Clone, Copy)]
pub struct BorrowedAttributes<'a> {
    source: AttributeSource<'a>,
}
impl fmt::Debug for BorrowedAttributes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedAttributes")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl PartialEq for BorrowedAttributes<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedAttributes<'_> {}
impl<'a> BorrowedAttributes<'a> {
    /// Borrow descriptors; the enclosing encoder validates values and limits.
    pub const fn from_slice(values: &'a [BorrowedAttributeTypeAndValue<'a>]) -> Self {
        Self {
            source: AttributeSource::Slice(values),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(values: &'a [super::AttributeTypeAndValue<'a>]) -> Self {
        Self {
            source: AttributeSource::Owned(values),
        }
    }
    /// Attribute count.
    pub const fn len(self) -> usize {
        match self.source {
            AttributeSource::Slice(values) => values.len(),
            AttributeSource::Wire(_, count) => count,
            #[cfg(feature = "alloc")]
            AttributeSource::Owned(values) => values.len(),
        }
    }
    /// Whether no attributes were supplied (invalid for an encoded RDN).
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable exact-size/fused traversal.
    pub const fn iter(self) -> BorrowedAttributesIter<'a> {
        BorrowedAttributesIter {
            source: self.source,
            offset: 0,
            remaining: self.len(),
        }
    }
}
/// Validated attribute traversal without allocation.
#[derive(Clone)]
pub struct BorrowedAttributesIter<'a> {
    source: AttributeSource<'a>,
    offset: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedAttributesIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedAttributesIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedAttributesIter<'a> {
    type Item = BorrowedAttributeTypeAndValue<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            AttributeSource::Slice(values) => *values.get(self.offset)?,
            #[cfg(feature = "alloc")]
            AttributeSource::Owned(values) => {
                let value = values.get(self.offset)?;
                BorrowedAttributeTypeAndValue {
                    attribute_type: value.attribute_type.as_borrowed(),
                    value: value.value,
                }
            }
            AttributeSource::Wire(bytes, _) => {
                let (attribute, tail) = decode_tlv(&bytes[self.offset..]).ok()?;
                self.offset = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_attribute(
                    attribute,
                    DirectoryLimits {
                        max_attribute_value_len: usize::MAX,
                        ..DirectoryLimits::default()
                    },
                )
                .ok();
            }
        };
        self.offset += 1;
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedAttributesIter<'_> {}
impl core::iter::FusedIterator for BorrowedAttributesIter<'_> {}
/// Non-empty RDN when validated/encoded; order is preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedRelativeDistinguishedName<'a> {
    /// Attribute descriptors or validated wire views.
    pub attributes: BorrowedAttributes<'a>,
}
#[derive(Clone, Copy)]
enum RdnSource<'a> {
    Slice(&'a [BorrowedRelativeDistinguishedName<'a>]),
    Wire(&'a [u8], usize, DirectoryLimits),
    #[cfg(feature = "alloc")]
    Owned(&'a [super::RelativeDistinguishedName<'a>]),
}
/// RDN sequence over descriptors or fully validated received contents.
#[derive(Clone, Copy)]
pub struct BorrowedRdns<'a> {
    source: RdnSource<'a>,
}
impl fmt::Debug for BorrowedRdns<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedRdns")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl PartialEq for BorrowedRdns<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedRdns<'_> {}
impl<'a> BorrowedRdns<'a> {
    /// Borrow ordered RDN descriptors; encoding validates all nested attributes.
    pub const fn from_slice(values: &'a [BorrowedRelativeDistinguishedName<'a>]) -> Self {
        Self {
            source: RdnSource::Slice(values),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(values: &'a [super::RelativeDistinguishedName<'a>]) -> Self {
        Self {
            source: RdnSource::Owned(values),
        }
    }
    /// RDN count.
    pub const fn len(self) -> usize {
        match self.source {
            RdnSource::Slice(values) => values.len(),
            RdnSource::Wire(_, count, _) => count,
            #[cfg(feature = "alloc")]
            RdnSource::Owned(values) => values.len(),
        }
    }
    /// Whether the name is the permitted empty root.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable exact-size/fused traversal.
    pub const fn iter(self) -> BorrowedRdnsIter<'a> {
        BorrowedRdnsIter {
            source: self.source,
            offset: 0,
            remaining: self.len(),
        }
    }
}
/// RDN traversal borrowing validated underlying storage.
#[derive(Clone)]
pub struct BorrowedRdnsIter<'a> {
    source: RdnSource<'a>,
    offset: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedRdnsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedRdnsIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedRdnsIter<'a> {
    type Item = BorrowedRelativeDistinguishedName<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            RdnSource::Slice(values) => *values.get(self.offset)?,
            #[cfg(feature = "alloc")]
            RdnSource::Owned(values) => BorrowedRelativeDistinguishedName {
                attributes: BorrowedAttributes::from_owned(&values.get(self.offset)?.attributes),
            },
            RdnSource::Wire(bytes, _, limits) => {
                let (rdn, tail) = decode_tlv(&bytes[self.offset..]).ok()?;
                self.offset = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_rdn(rdn, limits).ok();
            }
        };
        self.offset += 1;
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedRdnsIter<'_> {}
impl core::iter::FusedIterator for BorrowedRdnsIter<'_> {}
/// Ordered X.501 Name including the permitted empty root name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedDirectoryName<'a> {
    /// RDN sequence in caller/received order.
    pub rdns: BorrowedRdns<'a>,
}
fn decode_attribute(
    attribute: Tlv<'_>,
    limits: DirectoryLimits,
) -> Result<BorrowedAttributeTypeAndValue<'_>, DirectoryError> {
    let attribute = tag(attribute, SEQUENCE)?;
    let (oid, value_input) = decode_tlv(attribute.value)?;
    let oid = tag(oid, OID)?;
    let attribute_type = ObjectIdentifierRef::from_ber_contents(oid.value)?;
    let (value, tail) = decode_tlv(value_input)?;
    if !tail.is_empty() {
        return Err(DirectoryError::TrailingData);
    }
    limit(
        value.encoded_len,
        limits.max_attribute_value_len,
        "attribute value length",
    )?;
    Ok(BorrowedAttributeTypeAndValue {
        attribute_type,
        value: &value_input[..value.encoded_len],
    })
}
fn decode_rdn(
    rdn: Tlv<'_>,
    limits: DirectoryLimits,
) -> Result<BorrowedRelativeDistinguishedName<'_>, DirectoryError> {
    let rdn = tag(rdn, SET)?;
    let mut remaining = rdn.value;
    let mut count = 0;
    while !remaining.is_empty() {
        limit(
            count + 1,
            limits.max_attributes_per_rdn,
            "attributes per RDN",
        )?;
        let (attribute, tail) = decode_tlv(remaining)?;
        decode_attribute(attribute, limits)?;
        remaining = tail;
        count += 1;
    }
    if count == 0 {
        return Err(DirectoryError::EmptyRelativeDistinguishedName);
    }
    Ok(BorrowedRelativeDistinguishedName {
        attributes: BorrowedAttributes {
            source: AttributeSource::Wire(rdn.value, count),
        },
    })
}
/// Decode a complete Name, validating all nested RDNs/attributes before publication.
/// # Errors
/// BER, OIDs, empty RDNs, trailing bytes or any configured resource quota.
pub fn decode_name_borrowed(
    input: &[u8],
    limits: DirectoryLimits,
) -> Result<BorrowedDirectoryName<'_>, DirectoryError> {
    limit(input.len(), limits.max_encoded_len, "encoded length")?;
    let (name, tail) = decode_tlv(input)?;
    let name = tag(name, SEQUENCE)?;
    if !tail.is_empty() {
        return Err(DirectoryError::TrailingData);
    }
    let mut remaining = name.value;
    let mut count = 0;
    while !remaining.is_empty() {
        limit(count + 1, limits.max_rdns, "RDN count")?;
        let (rdn, tail) = decode_tlv(remaining)?;
        decode_rdn(rdn, limits)?;
        remaining = tail;
        count += 1;
    }
    Ok(BorrowedDirectoryName {
        rdns: BorrowedRdns {
            source: RdnSource::Wire(name.value, count, limits),
        },
    })
}
/// Decode one complete RDN and validate its entire attribute list.
/// # Errors
/// BER, empty RDN, invalid OID/open value, trailing bytes or quotas.
pub fn decode_relative_distinguished_name_borrowed(
    input: &[u8],
    limits: DirectoryLimits,
) -> Result<BorrowedRelativeDistinguishedName<'_>, DirectoryError> {
    limit(input.len(), limits.max_encoded_len, "encoded length")?;
    let (rdn, tail) = decode_tlv(input)?;
    if !tail.is_empty() {
        return Err(DirectoryError::TrailingData);
    }
    decode_rdn(rdn, limits)
}
fn encode_attribute(
    attribute: BorrowedAttributeTypeAndValue<'_>,
    limits: DirectoryLimits,
    writer: &mut Writer<'_>,
) -> Result<(), DirectorySliceError> {
    let (value, tail) = decode_tlv(attribute.value).map_err(DirectoryError::from)?;
    if !tail.is_empty() {
        return Err(DirectoryError::TrailingData.into());
    }
    limit(
        value.encoded_len,
        limits.max_attribute_value_len,
        "attribute value length",
    )?;
    let fields = |writer: &mut Writer<'_>| {
        writer.oid(OID, attribute.attribute_type)?;
        writer.raw(attribute.value)?;
        Ok::<_, DirectorySliceError>(())
    };
    let length = measured(fields)?;
    writer.header(SEQUENCE, length)?;
    fields(writer)
}
pub(crate) fn encode_rdn(
    rdn: BorrowedRelativeDistinguishedName<'_>,
    limits: DirectoryLimits,
    writer: &mut Writer<'_>,
) -> Result<(), DirectorySliceError> {
    if rdn.attributes.is_empty() {
        return Err(DirectoryError::EmptyRelativeDistinguishedName.into());
    }
    limit(
        rdn.attributes.len(),
        limits.max_attributes_per_rdn,
        "attributes per RDN",
    )?;
    let fields = |writer: &mut Writer<'_>| {
        let start = writer.position();
        for attribute in rdn.attributes.iter() {
            encode_attribute(attribute, limits, writer)?;
            limit(
                writer.position() - start,
                limits.max_encoded_len,
                "encoded length",
            )?;
        }
        Ok::<_, DirectorySliceError>(())
    };
    let length = measured(fields)?;
    writer.header(SET, length)?;
    fields(writer)
}
pub(crate) fn encode_name_value(
    name: BorrowedDirectoryName<'_>,
    limits: DirectoryLimits,
    writer: &mut Writer<'_>,
) -> Result<(), DirectorySliceError> {
    limit(name.rdns.len(), limits.max_rdns, "RDN count")?;
    let fields = |writer: &mut Writer<'_>| {
        let start = writer.position();
        for rdn in name.rdns.iter() {
            encode_rdn(rdn, limits, writer)?;
            limit(
                writer.position() - start,
                limits.max_encoded_len,
                "encoded length",
            )?;
        }
        Ok::<_, DirectorySliceError>(())
    };
    let length = measured(fields)?;
    limit(
        encoded_tlv_len(SEQUENCE, length)?,
        limits.max_encoded_len,
        "encoded length",
    )?;
    writer.header(SEQUENCE, length)?;
    fields(writer)
}
/// Encode a complete Name after validation, exact sizing and output capacity checks.
/// ```
/// use openiec61850_acse::directory::*;
/// let root = BorrowedDirectoryName { rdns: BorrowedRdns::from_slice(&[]) };
/// let mut output = [0xa5; 4];
/// let count = encode_name_into(root, DirectoryLimits::default(), &mut output)?;
/// assert_eq!(&output[..count], &[0x30, 0]);
/// assert_eq!(&output[count..], &[0xa5; 2]);
/// # Ok::<(), DirectorySliceError>(())
/// ```
/// Errors preserve every output byte; success preserves trailing capacity.
/// # Errors
/// Nested semantic/BER/quota error, size overflow or exact complete output capacity.
pub fn encode_name_into(
    name: BorrowedDirectoryName<'_>,
    limits: DirectoryLimits,
    output: &mut [u8],
) -> Result<usize, DirectorySliceError> {
    encode_into(output, |writer| encode_name_value(name, limits, writer))
}
/// Encode a complete non-empty RDN with the same atomic output guarantees as Name.
/// # Errors
/// Semantic/BER/quota failure, overflow or complete output capacity.
pub fn encode_relative_distinguished_name_into(
    rdn: BorrowedRelativeDistinguishedName<'_>,
    limits: DirectoryLimits,
    output: &mut [u8],
) -> Result<usize, DirectorySliceError> {
    rdn_length(rdn, limits)?;
    encode_into(output, |writer| encode_rdn(rdn, limits, writer))
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedRelativeDistinguishedName<'a> {
    /// Materialize an owned descriptor list while borrowing open value TLVs.
    pub fn to_owned(self) -> super::RelativeDistinguishedName<'a> {
        super::RelativeDistinguishedName {
            attributes: self
                .attributes
                .iter()
                .map(|attribute| super::AttributeTypeAndValue {
                    attribute_type: attribute.attribute_type.to_owned(),
                    value: attribute.value,
                })
                .collect(),
        }
    }
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedDirectoryName<'a> {
    /// Materialize owned RDN/attribute lists while borrowing open value TLVs.
    pub fn to_owned(self) -> super::DirectoryName<'a> {
        super::DirectoryName {
            rdns: self
                .rdns
                .iter()
                .map(BorrowedRelativeDistinguishedName::to_owned)
                .collect(),
        }
    }
}

pub(crate) fn rdn_length(
    rdn: BorrowedRelativeDistinguishedName<'_>,
    limits: DirectoryLimits,
) -> Result<usize, DirectorySliceError> {
    let length = measured(|writer| encode_rdn(rdn, limits, writer))?;
    limit(length, limits.max_encoded_len, "encoded length")?;
    Ok(length)
}
