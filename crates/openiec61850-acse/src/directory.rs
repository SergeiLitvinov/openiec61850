//! Bounded X.501 directory names for ACSE form-1 identities.
//! Standard baseline: ITU-T X.501 (11/1993), InformationFramework version 3.
//! Verification: `OPEN-NORMATIVE`. BER caller order is preserved; no DER sorting is claimed.
#[cfg(feature = "alloc")]
mod owned;
#[cfg(feature = "alloc")]
pub use owned::*;
pub(crate) mod borrowed;
pub use borrowed::{
    BorrowedAttributeTypeAndValue, BorrowedAttributes, BorrowedAttributesIter,
    BorrowedDirectoryName, BorrowedRdns, BorrowedRdnsIter, BorrowedRelativeDistinguishedName,
    DirectorySliceError, decode_name_borrowed, decode_relative_distinguished_name_borrowed,
    encode_name_into, encode_relative_distinguished_name_into,
};
use core::{error::Error, fmt};
use openiec61850_ber::{DecodeError as BerDecodeError, EncodeError as BerEncodeError, Tag};

/// Resource limits applied while encoding and decoding a directory name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryLimits {
    /// Maximum complete encoded name length.
    pub max_encoded_len: usize,
    /// Maximum relative distinguished names in a name.
    pub max_rdns: usize,
    /// Maximum attributes in one relative distinguished name.
    pub max_attributes_per_rdn: usize,
    /// Maximum complete encoded attribute-value TLV length.
    pub max_attribute_value_len: usize,
}

impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_encoded_len: 64 * 1024,
            max_rdns: 64,
            max_attributes_per_rdn: 16,
            max_attribute_value_len: 16 * 1024,
        }
    }
}

/// Failure to encode or decode a directory name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectoryError {
    /// The underlying BER framing is malformed.
    BerDecode(BerDecodeError),
    /// An OBJECT IDENTIFIER cannot be encoded.
    BerEncode(BerEncodeError),
    /// Caller output capacity or encoded size overflow.
    BerSlice(openiec61850_ber::SliceEncodeError),
    /// A field has a tag other than the required universal ASN.1 tag.
    UnexpectedTag {
        /// Required tag.
        expected: Tag,
        /// Observed tag.
        actual: Tag,
    },
    /// Bytes remain after a field that must contain exactly one ASN.1 value.
    TrailingData,
    /// X.501 requires every relative distinguished name to contain at least one attribute.
    EmptyRelativeDistinguishedName,
    /// A configured resource limit was exceeded.
    ResourceLimit {
        /// Name of the bounded resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BerDecode(error) => write!(formatter, "invalid directory-name BER: {error}"),
            Self::BerEncode(error) => write!(formatter, "cannot encode directory name: {error}"),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    formatter,
                    "unexpected directory-name tag {actual:?}, expected {expected:?}"
                )
            }
            Self::TrailingData => formatter.write_str("trailing data in directory-name field"),
            Self::EmptyRelativeDistinguishedName => {
                formatter.write_str("relative distinguished name is empty")
            }
            Self::ResourceLimit { resource, limit } => {
                write!(formatter, "directory-name {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for DirectoryError {}

impl From<BerDecodeError> for DirectoryError {
    fn from(error: BerDecodeError) -> Self {
        Self::BerDecode(error)
    }
}

impl From<BerEncodeError> for DirectoryError {
    fn from(error: BerEncodeError) -> Self {
        Self::BerEncode(error)
    }
}
