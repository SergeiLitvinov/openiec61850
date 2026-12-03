//! MMS Data values used by variable access services.
//!
//! Standard baseline: ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_ber::{
    Class, DecodeError as BerDecodeError, EncodeError as BerEncodeError, SliceEncodeError, Tag,
    decode_i64, decode_tlv,
};

use crate::BitString;
#[cfg(feature = "alloc")]
use openiec61850_ber::ObjectIdentifier;
use openiec61850_ber::ObjectIdentifierRef;

pub(crate) const ARRAY: Tag = Tag::new(Class::ContextSpecific, true, 1);
pub(crate) const STRUCTURE: Tag = Tag::new(Class::ContextSpecific, true, 2);
const BOOLEAN: Tag = Tag::new(Class::ContextSpecific, false, 3);
const BIT_STRING: Tag = Tag::new(Class::ContextSpecific, false, 4);
const INTEGER: Tag = Tag::new(Class::ContextSpecific, false, 5);
const UNSIGNED: Tag = Tag::new(Class::ContextSpecific, false, 6);
const FLOATING_POINT: Tag = Tag::new(Class::ContextSpecific, false, 7);
const OCTET_STRING: Tag = Tag::new(Class::ContextSpecific, false, 9);
pub(crate) const VISIBLE_STRING: Tag = Tag::new(Class::ContextSpecific, false, 10);
const GENERALIZED_TIME: Tag = Tag::new(Class::ContextSpecific, false, 11);
const BINARY_TIME: Tag = Tag::new(Class::ContextSpecific, false, 12);
const BCD: Tag = Tag::new(Class::ContextSpecific, false, 13);
const BOOLEAN_ARRAY: Tag = Tag::new(Class::ContextSpecific, false, 14);
const OBJECT_IDENTIFIER: Tag = Tag::new(Class::ContextSpecific, false, 15);
const MMS_STRING: Tag = Tag::new(Class::ContextSpecific, false, 16);
const UTC_TIME: Tag = Tag::new(Class::ContextSpecific, false, 17);

/// Borrowed or recursively owned MMS Data value.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(feature = "alloc")]
pub enum Data<'a> {
    /// Ordered array elements.
    Array(Vec<Self>),
    /// Ordered structure components.
    Structure(Vec<Self>),
    /// Boolean value.
    Boolean(bool),
    /// Bit string.
    BitString(BitString<'a>),
    /// Signed integer.
    Integer(i64),
    /// Unsigned integer.
    Unsigned(u64),
    /// MMS floating-point wire contents.
    FloatingPoint(&'a [u8]),
    /// Octet string.
    OctetString(&'a [u8]),
    /// VisibleString value.
    VisibleString(&'a [u8]),
    /// GeneralizedTime wire contents.
    GeneralizedTime(&'a [u8]),
    /// Binary-time wire contents (four or six octets).
    BinaryTime(&'a [u8]),
    /// Binary-coded decimal value.
    Bcd(i64),
    /// Boolean array encoded as a bit string.
    BooleanArray(BitString<'a>),
    /// ASN.1 object identifier.
    ObjectIdentifier(ObjectIdentifier),
    /// MMSString wire contents.
    MmsString(&'a [u8]),
    /// IEC-compatible eight-octet UTC time value.
    UtcTime(&'a [u8]),
}

/// Resource limits for recursive MMS Data processing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataLimits {
    /// Maximum complete encoded Data value size.
    pub max_encoded_size: usize,
    /// Maximum recursive array/structure depth.
    pub max_depth: usize,
    /// Maximum total values, including containers.
    pub max_values: usize,
    /// Maximum octets in one string-like or floating-point value.
    pub max_value_octets: usize,
}

impl Default for DataLimits {
    fn default() -> Self {
        Self {
            max_encoded_size: 16 * 1024 * 1024,
            max_depth: 32,
            max_values: 4096,
            max_value_octets: 1024 * 1024,
        }
    }
}

/// MMS Data codec error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataError {
    /// BER decoding failed.
    BerDecode(BerDecodeError),
    /// Encoded size overflow or exact caller output capacity failure.
    BerSlice(SliceEncodeError),
    /// OBJECT IDENTIFIER encoding failed.
    BerEncode(BerEncodeError),
    /// A tag is not an implemented MMS Data alternative.
    UnsupportedTag(Tag),
    /// BOOLEAN contents do not contain exactly one octet.
    InvalidBoolean,
    /// BIT STRING unused bits or padding are invalid.
    InvalidBitString,
    /// Unsigned integer is negative, overflowing, or non-minimal.
    InvalidUnsigned,
    /// VisibleString or GeneralizedTime contains unsupported octets.
    InvalidCharacterString,
    /// Binary time is not four or six octets.
    InvalidBinaryTime,
    /// UTC time is not eight octets.
    InvalidUtcTime,
    /// Trailing data follows a single value.
    TrailingData,
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for DataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BerDecode(error) => error.fmt(formatter),
            Self::BerEncode(error) => error.fmt(formatter),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::UnsupportedTag(tag) => write!(formatter, "unsupported MMS Data tag {tag:?}"),
            Self::InvalidBoolean => formatter.write_str("invalid MMS BOOLEAN"),
            Self::InvalidBitString => formatter.write_str("invalid MMS BIT STRING"),
            Self::InvalidUnsigned => formatter.write_str("invalid MMS unsigned integer"),
            Self::InvalidCharacterString => formatter.write_str("invalid MMS character string"),
            Self::InvalidBinaryTime => formatter.write_str("invalid MMS binary time"),
            Self::InvalidUtcTime => formatter.write_str("invalid MMS UTC time"),
            Self::TrailingData => formatter.write_str("trailing data after MMS Data value"),
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "MMS Data {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for DataError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BerDecode(error) => Some(error),
            Self::BerEncode(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BerDecodeError> for DataError {
    fn from(error: BerDecodeError) -> Self {
        Self::BerDecode(error)
    }
}

impl From<BerEncodeError> for DataError {
    fn from(error: BerEncodeError) -> Self {
        Self::BerEncode(error)
    }
}

fn enforce_limit(actual: usize, limit: usize, resource: &'static str) -> Result<(), DataError> {
    if actual > limit {
        Err(DataError::ResourceLimitExceeded { resource, limit })
    } else {
        Ok(())
    }
}

fn validate_bit_string(value: BitString<'_>) -> Result<(), DataError> {
    if value.unused_bits > 7
        || (value.bytes.is_empty() && value.unused_bits != 0)
        || (value.unused_bits != 0
            && value
                .bytes
                .last()
                .is_some_and(|last| last & ((1_u8 << value.unused_bits) - 1) != 0))
    {
        Err(DataError::InvalidBitString)
    } else {
        Ok(())
    }
}

fn decode_bit_string(value: &[u8]) -> Result<BitString<'_>, DataError> {
    let (&unused_bits, bytes) = value.split_first().ok_or(DataError::InvalidBitString)?;
    let value = BitString { unused_bits, bytes };
    validate_bit_string(value)?;
    Ok(value)
}

fn decode_unsigned(value: &[u8]) -> Result<u64, DataError> {
    if value.is_empty() || value[0] & 0x80 != 0 || value.len() > 9 {
        return Err(DataError::InvalidUnsigned);
    }
    if value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0 {
        return Err(DataError::InvalidUnsigned);
    }
    let value = if value.len() == 9 {
        if value[0] != 0 || value[1] & 0x80 == 0 {
            return Err(DataError::InvalidUnsigned);
        }
        &value[1..]
    } else {
        value
    };
    let mut result = 0_u64;
    for octet in value {
        result = (result << 8) | u64::from(*octet);
    }
    Ok(result)
}

fn validate_visible(value: &[u8]) -> Result<(), DataError> {
    if value.iter().all(|octet| (0x20..=0x7e).contains(octet)) {
        Ok(())
    } else {
        Err(DataError::InvalidCharacterString)
    }
}

/// Encodes one MMS Data value using default limits.
///
/// # Errors
///
/// Returns [`DataError`] for invalid values or exceeded limits. Output remains unchanged on error.
#[cfg(feature = "alloc")]
pub fn encode_data(value: &Data<'_>, output: &mut Vec<u8>) -> Result<(), DataError> {
    encode_data_with_limits(value, DataLimits::default(), output)
}

/// Encodes one MMS Data value using explicit limits.
///
/// # Errors
///
/// Returns [`DataError`] for invalid values or exceeded limits. Output remains unchanged on error.
#[cfg(feature = "alloc")]
pub fn encode_data_with_limits(
    value: &Data<'_>,
    limits: DataLimits,
    output: &mut Vec<u8>,
) -> Result<(), DataError> {
    encode_data_with_output_limit(value, limits, usize::MAX, output)
}

/// Encode one MMS Data value with separate value and output byte limits.
/// # Errors
/// Invalid values or exceeded limits. An output limit failure returns
/// `DataError::BerSlice` without extending the output.
#[cfg(feature = "alloc")]
pub fn encode_data_with_output_limit(
    value: &Data<'_>,
    limits: DataLimits,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), DataError> {
    let value = BorrowedData::from_owned(value);
    crate::writer::append_bounded(output, maximum, |writer| {
        borrowed::encode_complete(value, limits, writer)
    })
}

fn decode_octets(value: &[u8], limits: DataLimits) -> Result<&[u8], DataError> {
    enforce_limit(value.len(), limits.max_value_octets, "value octets")?;
    Ok(value)
}

/// Decodes one MMS Data value using default limits.
///
/// # Errors
///
/// Returns [`DataError`] for malformed data, trailing input, or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_data(input: &[u8]) -> Result<Data<'_>, DataError> {
    decode_data_with_limits(input, DataLimits::default())
}

/// Decodes one MMS Data value using explicit limits.
///
/// # Errors
///
/// Returns [`DataError`] for malformed data, trailing input, or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_data_with_limits(input: &[u8], limits: DataLimits) -> Result<Data<'_>, DataError> {
    Ok(decode_data_borrowed_with_limits(input, limits)?.to_owned())
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn round_trips_nested_data() {
        let value = Data::Structure(vec![
            Data::Boolean(true),
            Data::Integer(-42),
            Data::Unsigned(u64::MAX),
            Data::Array(vec![Data::VisibleString(b"LD0"), Data::UtcTime(&[0; 8])]),
        ]);
        let mut encoded = Vec::new();
        encode_data(&value, &mut encoded).expect("Data encode");
        assert_eq!(decode_data(&encoded), Ok(value));
    }

    #[test]
    fn enforces_nesting_limit_atomically() {
        let value = Data::Array(vec![Data::Array(vec![Data::Boolean(false)])]);
        let mut output = vec![0xaa];
        let limits = DataLimits {
            max_depth: 1,
            ..DataLimits::default()
        };
        assert!(matches!(
            encode_data_with_limits(&value, limits, &mut output),
            Err(DataError::ResourceLimitExceeded {
                resource: "nesting depth",
                ..
            })
        ));
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn rejects_invalid_times() {
        assert_eq!(
            encode_data(&Data::UtcTime(&[0; 7]), &mut Vec::new()),
            Err(DataError::InvalidUtcTime)
        );
        assert_eq!(
            encode_data(&Data::BinaryTime(&[0; 5]), &mut Vec::new()),
            Err(DataError::InvalidBinaryTime)
        );
    }
    #[test]
    fn boolean_accepts_ber_nonzero_octets_and_rejects_invalid_lengths() {
        for value in [0, 1, 0x7f, 0xff] {
            let bytes = [0x83, 1, value];
            assert_eq!(decode_data(&bytes), Ok(Data::Boolean(value != 0)));
        }
        for invalid in [&[0x83, 0][..], &[0x83, 2, 0, 1]] {
            assert_eq!(decode_data(invalid), Err(DataError::InvalidBoolean));
        }
    }
}

impl From<SliceEncodeError> for DataError {
    fn from(error: SliceEncodeError) -> Self {
        Self::BerSlice(error)
    }
}
mod borrowed;
pub use borrowed::{
    BorrowedData, BorrowedDataIter, BorrowedDataValues, decode_data_borrowed,
    decode_data_borrowed_with_limits, encode_data_into, encode_data_into_with_limits,
    encoded_data_size,
};

pub(crate) use borrowed::encode_complete as encode_borrowed_data;
pub(crate) use borrowed::validate_complete as validate_borrowed_data;
pub(crate) use borrowed::{validate as validate_data_fragment, write_value as write_data_fragment};
