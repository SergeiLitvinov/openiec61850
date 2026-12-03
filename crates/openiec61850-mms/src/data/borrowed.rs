//! Shared core Data wire engine and borrowed recursive value storage.
#[cfg(feature = "alloc")]
use super::Data;
use super::{
    ARRAY, BCD, BINARY_TIME, BIT_STRING, BOOLEAN, BOOLEAN_ARRAY, BitString, DataError, DataLimits,
    FLOATING_POINT, GENERALIZED_TIME, INTEGER, MMS_STRING, OBJECT_IDENTIFIER, OCTET_STRING,
    ObjectIdentifierRef, STRUCTURE, SliceEncodeError, Tag, UNSIGNED, UTC_TIME, VISIBLE_STRING,
    decode_bit_string, decode_i64, decode_octets, decode_tlv, decode_unsigned, enforce_limit,
    validate_bit_string, validate_visible,
};
use crate::writer::Writer;
use core::iter::FusedIterator;
use openiec61850_ber::{encode_i64_into, encoded_tlv_len};
/// Allocation-free MMS Data value. Containers reference application slices or validated wire bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedData<'a> {
    /// Ordered array elements.
    Array(BorrowedDataValues<'a>),
    /// Ordered structure components.
    Structure(BorrowedDataValues<'a>),
    /// Boolean; nonzero peer BER octets are accepted and canonical encoding uses ff.
    Boolean(bool),
    /// Bit string.
    BitString(BitString<'a>),
    /// Signed integer.
    Integer(i64),
    /// Unsigned integer.
    Unsigned(u64),
    /// Existing opaque floating-point wire contents.
    FloatingPoint(&'a [u8]),
    /// Octet string.
    OctetString(&'a [u8]),
    /// Existing VisibleString subset.
    VisibleString(&'a [u8]),
    /// Existing GeneralizedTime wire subset.
    GeneralizedTime(&'a [u8]),
    /// Four- or six-octet binary time.
    BinaryTime(&'a [u8]),
    /// Existing signed BCD representation.
    Bcd(i64),
    /// Boolean array as bit string.
    BooleanArray(BitString<'a>),
    /// Validated borrowed OID arcs or wire contents.
    ObjectIdentifier(ObjectIdentifierRef<'a>),
    /// Existing opaque MMSString contents.
    MmsString(&'a [u8]),
    /// Eight-octet UTC time.
    UtcTime(&'a [u8]),
}
#[derive(Clone, Copy, Debug)]
enum ValuesSource<'a> {
    Slice(&'a [BorrowedData<'a>]),
    Wire(&'a [u8]),
    #[cfg(feature = "alloc")]
    Owned(&'a [Data<'a>]),
    #[cfg(feature = "alloc")]
    Runner(&'a [crate::runner::OwnedData]),
}
/// Immutable child sequence; construction from slices is validated during encoding.
/// Decoded wire sequences have passed complete recursive validation before publication.
#[derive(Clone, Copy)]
pub struct BorrowedDataValues<'a> {
    source: ValuesSource<'a>,
    count: usize,
}

impl core::fmt::Debug for BorrowedDataValues<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedDataValues")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedDataValues<'a> {
    // Callers must validate each complete top-level Data with their service quotas first.
    pub(crate) const fn from_validated_wire(bytes: &'a [u8], count: usize) -> Self {
        Self {
            source: ValuesSource::Wire(bytes),
            count,
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(values: &'a [Data<'a>]) -> Self {
        Self {
            source: ValuesSource::Owned(values),
            count: values.len(),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_runner(values: &'a [crate::runner::OwnedData]) -> Self {
        Self {
            source: ValuesSource::Runner(values),
            count: values.len(),
        }
    }
    /// Reference fixed or application-owned children without allocating.
    pub const fn from_slice(values: &'a [BorrowedData<'a>]) -> Self {
        Self {
            source: ValuesSource::Slice(values),
            count: values.len(),
        }
    }
    /// Number of immediate children, excluding descendants.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether this container has no children.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Borrow consecutive immediate children without copying or allocation.
    /// Returns None for overflow or out-of-bounds selection; empty ranges at the end are valid.
    /// Wire-backed views retain complete child TLVs. Application children are not validated here;
    /// their ordinary complete Data validation still runs when encoded or attached to a model.
    pub fn get_range(self, start: usize, count: usize) -> Option<Self> {
        let end = start.checked_add(count)?;
        if end > self.count {
            return None;
        }
        let source = match self.source {
            ValuesSource::Slice(values) => ValuesSource::Slice(values.get(start..end)?),
            ValuesSource::Wire(mut bytes) => {
                for _ in 0..start {
                    bytes = decode_tlv(bytes).ok()?.1;
                }
                let mut remainder = bytes;
                for _ in 0..count {
                    remainder = decode_tlv(remainder).ok()?.1;
                }
                ValuesSource::Wire(&bytes[..bytes.len() - remainder.len()])
            }
            #[cfg(feature = "alloc")]
            ValuesSource::Owned(values) => ValuesSource::Owned(values.get(start..end)?),
            #[cfg(feature = "alloc")]
            ValuesSource::Runner(values) => ValuesSource::Runner(values.get(start..end)?),
        };
        Some(Self { source, count })
    }
    /// Iterate copied scalar/views, borrowing original child storage or immutable wire bytes.
    pub const fn iter(self) -> BorrowedDataIter<'a> {
        BorrowedDataIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
impl PartialEq for BorrowedDataValues<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedDataValues<'_> {}
/// Exact-size, fused iterator over a child sequence without allocation.
#[derive(Clone)]
pub struct BorrowedDataIter<'a> {
    source: ValuesSource<'a>,
    remaining: usize,
}

impl core::fmt::Debug for BorrowedDataIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedDataIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedDataIter<'a> {
    type Item = BorrowedData<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            ValuesSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ValuesSource::Slice(rest);
                *value
            }
            ValuesSource::Wire(bytes) => {
                let (value, rest) = decode_value(bytes, 0, &mut 0, unlimited(), false).ok()?;
                self.source = ValuesSource::Wire(rest);
                value
            }
            #[cfg(feature = "alloc")]
            ValuesSource::Owned(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ValuesSource::Owned(rest);
                BorrowedData::from_owned(value)
            }
            #[cfg(feature = "alloc")]
            ValuesSource::Runner(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ValuesSource::Runner(rest);
                value.borrow_data()
            }
        };
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedDataIter<'_> {}
impl FusedIterator for BorrowedDataIter<'_> {}
const fn unlimited() -> DataLimits {
    DataLimits {
        max_encoded_size: usize::MAX,
        max_depth: usize::MAX,
        max_values: usize::MAX,
        max_value_octets: usize::MAX,
    }
}
fn decode_value<'a>(
    input: &'a [u8],
    depth: usize,
    count: &mut usize,
    limits: DataLimits,
    validate_children: bool,
) -> Result<(BorrowedData<'a>, &'a [u8]), DataError> {
    enforce_limit(depth, limits.max_depth, "nesting depth")?;
    *count += 1;
    enforce_limit(*count, limits.max_values, "value count")?;
    let (tlv, remainder) = decode_tlv(input)?;
    let value = match tlv.tag {
        ARRAY | STRUCTURE => {
            let mut children = 0;
            let mut fields = tlv.value;
            while !fields.is_empty() {
                fields = if validate_children {
                    decode_value(fields, depth + 1, count, limits, true)?.1
                } else {
                    decode_tlv(fields)?.1
                };
                children += 1;
            }
            let values = BorrowedDataValues {
                source: ValuesSource::Wire(tlv.value),
                count: children,
            };
            if tlv.tag == ARRAY {
                BorrowedData::Array(values)
            } else {
                BorrowedData::Structure(values)
            }
        }
        BOOLEAN => match tlv.value {
            [value] => BorrowedData::Boolean(*value != 0),
            _ => return Err(DataError::InvalidBoolean),
        },
        BIT_STRING => {
            enforce_limit(tlv.value.len(), limits.max_value_octets, "value octets")?;
            BorrowedData::BitString(decode_bit_string(tlv.value)?)
        }
        INTEGER => BorrowedData::Integer(decode_i64(tlv.value)?),
        UNSIGNED => BorrowedData::Unsigned(decode_unsigned(tlv.value)?),
        FLOATING_POINT => BorrowedData::FloatingPoint(decode_octets(tlv.value, limits)?),
        OCTET_STRING => BorrowedData::OctetString(decode_octets(tlv.value, limits)?),
        VISIBLE_STRING => {
            validate_visible(tlv.value)?;
            BorrowedData::VisibleString(decode_octets(tlv.value, limits)?)
        }
        GENERALIZED_TIME => {
            validate_visible(tlv.value)?;
            BorrowedData::GeneralizedTime(decode_octets(tlv.value, limits)?)
        }
        BINARY_TIME => {
            if !matches!(tlv.value.len(), 4 | 6) {
                return Err(DataError::InvalidBinaryTime);
            }
            BorrowedData::BinaryTime(tlv.value)
        }
        BCD => BorrowedData::Bcd(decode_i64(tlv.value)?),
        BOOLEAN_ARRAY => {
            enforce_limit(tlv.value.len(), limits.max_value_octets, "value octets")?;
            BorrowedData::BooleanArray(decode_bit_string(tlv.value)?)
        }
        OBJECT_IDENTIFIER => {
            enforce_limit(tlv.value.len(), limits.max_value_octets, "value octets")?;
            BorrowedData::ObjectIdentifier(ObjectIdentifierRef::from_ber_contents(tlv.value)?)
        }
        MMS_STRING => BorrowedData::MmsString(decode_octets(tlv.value, limits)?),
        UTC_TIME => {
            if tlv.value.len() != 8 {
                return Err(DataError::InvalidUtcTime);
            }
            BorrowedData::UtcTime(tlv.value)
        }
        _ => return Err(DataError::UnsupportedTag(tlv.tag)),
    };
    Ok((value, remainder))
}

/// Decode a whole validated Data tree borrowing the original input; default depth is 32.
/// # Errors
/// Existing Data/BER validation, trailing bytes or any recursive quota.
pub fn decode_data_borrowed(input: &[u8]) -> Result<BorrowedData<'_>, DataError> {
    decode_data_borrowed_with_limits(input, DataLimits::default())
}
/// Validate the entire tree before returning views, retaining existing quota/error order.
/// Validation uses recursion bounded by max_depth; choose this limit for the target stack.
/// # Errors
/// Existing Data/BER validation, trailing bytes or encoded-size/depth/count/octet quotas.
pub fn decode_data_borrowed_with_limits(
    input: &[u8],
    limits: DataLimits,
) -> Result<BorrowedData<'_>, DataError> {
    enforce_limit(input.len(), limits.max_encoded_size, "encoded size")?;
    let (value, rest) = decode_value(input, 0, &mut 0, limits, true)?;
    if !rest.is_empty() {
        return Err(DataError::TrailingData);
    }
    Ok(value)
}

#[derive(Clone, Copy)]
enum Contents<'a> {
    Children(BorrowedDataValues<'a>),
    Bytes(&'a [u8]),
    Boolean(bool),
    Bits(BitString<'a>),
    Signed(i64),
    Unsigned(u64),
    Oid(ObjectIdentifierRef<'a>),
}
fn describe(value: BorrowedData<'_>, limits: DataLimits) -> Result<(Tag, Contents<'_>), DataError> {
    Ok(match value {
        BorrowedData::Array(values) => (ARRAY, Contents::Children(values)),
        BorrowedData::Structure(values) => (STRUCTURE, Contents::Children(values)),
        BorrowedData::Boolean(value) => (BOOLEAN, Contents::Boolean(value)),
        BorrowedData::Integer(value) => (INTEGER, Contents::Signed(value)),
        BorrowedData::Bcd(value) => (BCD, Contents::Signed(value)),
        BorrowedData::Unsigned(value) => (UNSIGNED, Contents::Unsigned(value)),
        BorrowedData::BitString(bits) | BorrowedData::BooleanArray(bits) => {
            enforce_limit(bits.bytes.len(), limits.max_value_octets, "value octets")?;
            validate_bit_string(bits)?;
            (
                if matches!(value, BorrowedData::BitString(_)) {
                    BIT_STRING
                } else {
                    BOOLEAN_ARRAY
                },
                Contents::Bits(bits),
            )
        }
        BorrowedData::FloatingPoint(bytes)
        | BorrowedData::OctetString(bytes)
        | BorrowedData::MmsString(bytes) => {
            enforce_limit(bytes.len(), limits.max_value_octets, "value octets")?;
            (
                match value {
                    BorrowedData::FloatingPoint(_) => FLOATING_POINT,
                    BorrowedData::OctetString(_) => OCTET_STRING,
                    _ => MMS_STRING,
                },
                Contents::Bytes(bytes),
            )
        }
        BorrowedData::VisibleString(bytes) | BorrowedData::GeneralizedTime(bytes) => {
            validate_visible(bytes)?;
            enforce_limit(bytes.len(), limits.max_value_octets, "value octets")?;
            (
                if matches!(value, BorrowedData::VisibleString(_)) {
                    VISIBLE_STRING
                } else {
                    GENERALIZED_TIME
                },
                Contents::Bytes(bytes),
            )
        }
        BorrowedData::BinaryTime(bytes) => {
            if !matches!(bytes.len(), 4 | 6) {
                return Err(DataError::InvalidBinaryTime);
            }
            (BINARY_TIME, Contents::Bytes(bytes))
        }
        BorrowedData::UtcTime(bytes) => {
            if bytes.len() != 8 {
                return Err(DataError::InvalidUtcTime);
            }
            (UTC_TIME, Contents::Bytes(bytes))
        }
        BorrowedData::ObjectIdentifier(oid) => {
            enforce_limit(
                oid.encoded_contents_len(),
                limits.max_value_octets,
                "value octets",
            )?;
            (OBJECT_IDENTIFIER, Contents::Oid(oid))
        }
    })
}
pub(crate) fn validate(
    value: BorrowedData<'_>,
    depth: usize,
    count: &mut usize,
    limits: DataLimits,
) -> Result<(), DataError> {
    enforce_limit(depth, limits.max_depth, "nesting depth")?;
    *count = count.checked_add(1).ok_or(SliceEncodeError::SizeOverflow)?;
    enforce_limit(*count, limits.max_values, "value count")?;
    if let (_, Contents::Children(values)) = describe(value, limits)? {
        for child in values.iter() {
            validate(child, depth + 1, count, limits)?;
        }
    }
    Ok(())
}
fn unsigned_bytes(value: u64) -> ([u8; 9], usize) {
    let raw = value.to_be_bytes();
    let start = raw.iter().position(|byte| *byte != 0).unwrap_or(7);
    let prefix = usize::from(raw[start] & 0x80 != 0);
    let length = 8 - start + prefix;
    let mut bytes = [0; 9];
    bytes[prefix..length].copy_from_slice(&raw[start..]);
    (bytes, length)
}
fn contents_len(value: Contents<'_>) -> Result<usize, DataError> {
    Ok(match value {
        Contents::Children(values) => {
            let mut length = 0_usize;
            for value in values.iter() {
                length = length
                    .checked_add(encoded_len(value)?)
                    .ok_or(SliceEncodeError::SizeOverflow)?;
            }
            length
        }
        Contents::Bytes(bytes) => bytes.len(),
        Contents::Boolean(_) => 1,
        Contents::Bits(value) => value
            .bytes
            .len()
            .checked_add(1)
            .ok_or(SliceEncodeError::SizeOverflow)?,
        Contents::Signed(value) => encode_i64_into(value, &mut [0; 8])?,
        Contents::Unsigned(value) => unsigned_bytes(value).1,
        Contents::Oid(value) => value.encoded_contents_len(),
    })
}
fn encoded_len(value: BorrowedData<'_>) -> Result<usize, DataError> {
    let (tag, contents) = describe(value, unlimited())?;
    Ok(encoded_tlv_len(tag, contents_len(contents)?)?)
}
pub(crate) fn write_value(
    value: BorrowedData<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), DataError> {
    let (tag, contents) = describe(value, unlimited())?;
    writer.header(tag, contents_len(contents)?)?;
    match contents {
        Contents::Children(values) => {
            for value in values.iter() {
                write_value(value, writer)?;
            }
        }
        Contents::Bytes(bytes) => writer.raw(bytes)?,
        Contents::Boolean(value) => writer.raw(&[if value { 0xff } else { 0 }])?,
        Contents::Bits(value) => {
            writer.raw(&[value.unused_bits])?;
            writer.raw(value.bytes)?;
        }
        Contents::Signed(value) => {
            let mut bytes = [0; 8];
            let n = encode_i64_into(value, &mut bytes)?;
            writer.raw(&bytes[..n])?;
        }
        Contents::Unsigned(value) => {
            let (bytes, n) = unsigned_bytes(value);
            writer.raw(&bytes[..n])?;
        }
        Contents::Oid(value) => writer.oid(value)?,
    }
    Ok(())
}
pub(crate) fn encode_complete(
    value: BorrowedData<'_>,
    limits: DataLimits,
    writer: &mut Writer<'_>,
) -> Result<(), DataError> {
    validate_complete(value, limits)?;
    write_value(value, writer)
}
pub(crate) fn validate_complete(
    value: BorrowedData<'_>,
    limits: DataLimits,
) -> Result<(), DataError> {
    validate(value, 0, &mut 0, limits)?;
    enforce_limit(encoded_len(value)?, limits.max_encoded_size, "encoded size")?;
    Ok(())
}
/// Exact canonical size after whole-tree semantic and quota preflight, without output storage.
/// Use the same limits when encoding; no value, cursor or application bytes are changed.
/// # Errors
/// Existing Data validation, depth/value/octet/encoded-size quotas or size overflow.
pub fn encoded_data_size(value: BorrowedData<'_>, limits: DataLimits) -> Result<usize, DataError> {
    validate_complete(value, limits)?;
    encoded_len(value)
}
/// Encode one MMS Data value into caller storage after whole-tree semantic/quota/size preflight.
/// Success preserves the tail; all Result errors preserve the entire output.
/// # Errors
/// Existing Data validation/quotas, exact output capacity or encoded size overflow.
/// ```
/// use openiec61850_mms::data::{BorrowedData,BorrowedDataValues,
///     encode_data_into,decode_data_borrowed};
/// let children=[BorrowedData::Boolean(true),BorrowedData::Integer(-42)];
/// let value=BorrowedData::Structure(BorrowedDataValues::from_slice(&children));
/// let mut output=[0;64];
/// let n=encode_data_into(value,&mut output)?;
/// assert_eq!(decode_data_borrowed(&output[..n])?,value);
/// # Ok::<(),openiec61850_mms::data::DataError>(())
/// ```
pub fn encode_data_into(value: BorrowedData<'_>, output: &mut [u8]) -> Result<usize, DataError> {
    encode_data_into_with_limits(value, DataLimits::default(), output)
}
/// Encode a whole tree with explicit quotas and all-buffer preflight.
/// Recursion is bounded by max_depth; choose this quota for the target's stack budget.
/// # Errors
/// Existing validation/quotas, complete required output capacity or encoded size overflow.
pub fn encode_data_into_with_limits(
    value: BorrowedData<'_>,
    limits: DataLimits,
    output: &mut [u8],
) -> Result<usize, DataError> {
    crate::writer::encode_into(output, |writer| encode_complete(value, limits, writer))
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedData<'a> {
    pub(crate) fn from_owned(value: &'a Data<'a>) -> Self {
        match value {
            Data::Array(values) => Self::Array(BorrowedDataValues {
                source: ValuesSource::Owned(values),
                count: values.len(),
            }),
            Data::Structure(values) => Self::Structure(BorrowedDataValues {
                source: ValuesSource::Owned(values),
                count: values.len(),
            }),
            Data::Boolean(value) => Self::Boolean(*value),
            Data::Integer(value) => Self::Integer(*value),
            Data::Bcd(value) => Self::Bcd(*value),
            Data::Unsigned(value) => Self::Unsigned(*value),
            Data::BitString(value) => Self::BitString(*value),
            Data::BooleanArray(value) => Self::BooleanArray(*value),
            Data::FloatingPoint(value) => Self::FloatingPoint(value),
            Data::OctetString(value) => Self::OctetString(value),
            Data::VisibleString(value) => Self::VisibleString(value),
            Data::GeneralizedTime(value) => Self::GeneralizedTime(value),
            Data::BinaryTime(value) => Self::BinaryTime(value),
            Data::MmsString(value) => Self::MmsString(value),
            Data::UtcTime(value) => Self::UtcTime(value),
            Data::ObjectIdentifier(value) => Self::ObjectIdentifier(value.as_borrowed()),
        }
    }
    /// Collect this view into the existing owned container/OID representation.
    /// Byte-like values continue borrowing their original storage.
    /// This does not validate application-constructed values; validate through encoding first.
    pub fn to_owned(self) -> Data<'a> {
        match self {
            Self::Array(values) => Data::Array(values.iter().map(Self::to_owned).collect()),
            Self::Structure(values) => Data::Structure(values.iter().map(Self::to_owned).collect()),
            Self::Boolean(value) => Data::Boolean(value),
            Self::Integer(value) => Data::Integer(value),
            Self::Bcd(value) => Data::Bcd(value),
            Self::Unsigned(value) => Data::Unsigned(value),
            Self::BitString(value) => Data::BitString(value),
            Self::BooleanArray(value) => Data::BooleanArray(value),
            Self::FloatingPoint(value) => Data::FloatingPoint(value),
            Self::OctetString(value) => Data::OctetString(value),
            Self::VisibleString(value) => Data::VisibleString(value),
            Self::GeneralizedTime(value) => Data::GeneralizedTime(value),
            Self::BinaryTime(value) => Data::BinaryTime(value),
            Self::MmsString(value) => Data::MmsString(value),
            Self::UtcTime(value) => Data::UtcTime(value),
            Self::ObjectIdentifier(value) => Data::ObjectIdentifier(value.to_owned()),
        }
    }
}
