//! Temporary owned storage for materialized SCL values, including IEEE floating point.
//! ISO 9506-2:2003 14.4.2.2: exponent width followed by most-significant-first bits.
use super::{Data, SclModelError};
use alloc::borrow::ToOwned;
use alloc::vec::Vec;

pub(super) enum MaterializedData<'a> {
    Scalar(Data<'a>),
    Array(Vec<Self>),
    Structure(Vec<Self>),
    Octets(Vec<u8>),
    EntryId([u8; 8]),
    Bits(openiec61850_scl::lexical::SclBitString),
    Utc([u8; 8]),
    EntryTime([u8; 6]),
    Float32([u8; 5]),
    Float64([u8; 9]),
}
impl MaterializedData<'_> {
    pub(super) fn as_data(&self) -> Data<'_> {
        match self {
            Self::Scalar(value) => value.clone(),
            Self::Array(values) => Data::Array(values.iter().map(Self::as_data).collect()),
            Self::Structure(values) => Data::Structure(values.iter().map(Self::as_data).collect()),
            Self::Octets(bytes) => Data::OctetString(bytes),
            Self::EntryId(bytes) => Data::OctetString(bytes),
            Self::Bits(field) => Data::BitString(openiec61850_mms::BitString {
                bytes: field.bytes(),
                unused_bits: field.unused_bits(),
            }),
            Self::Utc(bytes) => Data::UtcTime(bytes),
            Self::EntryTime(bytes) => Data::BinaryTime(bytes),
            Self::Float32(bytes) => Data::FloatingPoint(bytes),
            Self::Float64(bytes) => Data::FloatingPoint(bytes),
        }
    }
    pub(super) fn float32(lexical: &str, name: &str) -> Result<Self, SclModelError> {
        openiec61850_mms::ied::scl_values::parse_float32_val(lexical)
            .map(Self::Float32)
            .ok_or_else(|| SclModelError::InvalidValue(name.to_owned()))
    }
    pub(super) fn float64(lexical: &str, name: &str) -> Result<Self, SclModelError> {
        openiec61850_mms::ied::scl_values::parse_float64_val(lexical)
            .map(Self::Float64)
            .ok_or_else(|| SclModelError::InvalidValue(name.to_owned()))
    }
}
