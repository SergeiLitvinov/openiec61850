//! Bounded codecs for X.501 directory names used by ACSE form-1 identities.
//!
//! Standard baseline: ITU-T X.501 (11/1993), InformationFramework version 3,
//! `Name`, `RDNSequence`, `RelativeDistinguishedName`, and `AttributeTypeAndValue`.
//! Verification: `OPEN-NORMATIVE`.

use super::{DirectoryError, DirectoryLimits};
use alloc::vec;
use alloc::vec::Vec;

use openiec61850_ber::ObjectIdentifier;

/// One X.501 attribute type and its complete, type-dependent ASN.1 value TLV.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttributeTypeAndValue<'a> {
    /// Attribute type OBJECT IDENTIFIER.
    pub attribute_type: ObjectIdentifier,
    /// Complete BER TLV for the open `ATTRIBUTE.&Type` value.
    pub value: &'a [u8],
}

/// A non-empty SET of naming attributes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelativeDistinguishedName<'a> {
    /// Attribute type and value pairs in received or requested BER order.
    pub attributes: Vec<AttributeTypeAndValue<'a>>,
}

/// An X.501 `Name` using its version-3 `rdnSequence` choice.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirectoryName<'a> {
    /// Ordered sequence of relative distinguished names, from root toward the named object.
    pub rdns: Vec<RelativeDistinguishedName<'a>>,
}

/// Decodes one complete X.501 `Name` with default resource limits.
///
/// # Errors
///
/// Returns [`DirectoryError`] for malformed BER, an invalid X.501 structure, trailing input, or a
/// resource-limit violation.
pub fn decode_name(input: &[u8]) -> Result<DirectoryName<'_>, DirectoryError> {
    decode_name_with_limits(input, DirectoryLimits::default())
}

/// Decodes one complete X.501 `Name` with explicit resource limits.
///
/// Attribute values are borrowed as complete BER TLVs because their ASN.1 type is selected by the
/// attribute OBJECT IDENTIFIER and is intentionally left open by X.501.
///
/// # Errors
///
/// Returns [`DirectoryError`] for malformed BER, an invalid X.501 structure, trailing input, or a
/// resource-limit violation.
pub fn decode_name_with_limits(
    input: &[u8],
    limits: DirectoryLimits,
) -> Result<DirectoryName<'_>, DirectoryError> {
    Ok(super::decode_name_borrowed(input, limits)?.to_owned())
}

/// Decodes one complete X.501 `RelativeDistinguishedName` with explicit limits.
///
/// # Errors
///
/// Returns [`DirectoryError`] for malformed BER, an empty RDN, trailing input, or a resource-limit
/// violation.
pub fn decode_relative_distinguished_name_with_limits(
    input: &[u8],
    limits: DirectoryLimits,
) -> Result<RelativeDistinguishedName<'_>, DirectoryError> {
    Ok(super::decode_relative_distinguished_name_borrowed(input, limits)?.to_owned())
}

/// Encodes an X.501 `Name` using definite-length BER and default resource limits.
///
/// # Errors
///
/// Returns [`DirectoryError`] for invalid open attribute-value TLVs, empty RDNs, invalid OBJECT
/// IDENTIFIERs, or a resource-limit violation.
pub fn encode_name(name: &DirectoryName<'_>) -> Result<Vec<u8>, DirectoryError> {
    encode_name_with_limits(name, DirectoryLimits::default())
}

/// Encodes an X.501 `Name` using definite-length BER and explicit resource limits.
///
/// # Errors
///
/// Returns [`DirectoryError`] for invalid open attribute-value TLVs, empty RDNs, invalid OBJECT
/// IDENTIFIERs, or a resource-limit violation.
pub fn encode_name_with_limits(
    name: &DirectoryName<'_>,
    limits: DirectoryLimits,
) -> Result<Vec<u8>, DirectoryError> {
    let borrowed = super::BorrowedDirectoryName {
        rdns: super::BorrowedRdns::from_owned(&name.rdns),
    };
    let required = crate::writer::measured(|writer| {
        super::borrowed::encode_name_value(borrowed, limits, writer)
    })?;
    let mut output = vec![0; required];
    super::encode_name_into(borrowed, limits, &mut output)?;
    Ok(output)
}

/// Encodes one X.501 `RelativeDistinguishedName` using definite-length BER and explicit limits.
///
/// # Errors
///
/// Returns [`DirectoryError`] for an empty RDN, invalid open value TLVs or OBJECT IDENTIFIERs, or a
/// resource-limit violation.
pub fn encode_relative_distinguished_name_with_limits(
    rdn: &RelativeDistinguishedName<'_>,
    limits: DirectoryLimits,
) -> Result<Vec<u8>, DirectoryError> {
    let borrowed = super::BorrowedRelativeDistinguishedName {
        attributes: super::BorrowedAttributes::from_owned(&rdn.attributes),
    };
    let required = super::borrowed::rdn_length(borrowed, limits)?;
    let mut output = vec![0; required];
    super::encode_relative_distinguished_name_into(borrowed, limits, &mut output)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn common_name() -> ObjectIdentifier {
        ObjectIdentifier::new(vec![2, 5, 4, 3]).expect("valid commonName OID")
    }

    #[test]
    fn round_trips_name_and_preserves_open_attribute_value() {
        let name = DirectoryName {
            rdns: vec![RelativeDistinguishedName {
                attributes: vec![AttributeTypeAndValue {
                    attribute_type: common_name(),
                    value: &[0x0c, 0x04, b's', b'e', b'r', b'v'],
                }],
            }],
        };

        let encoded = encode_name(&name).expect("valid name");
        let decoded = decode_name(&encoded).expect("encoded name must decode");

        assert_eq!(decoded, name);
        assert_eq!(
            encoded,
            [
                0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, b's',
                b'e', b'r', b'v'
            ]
        );
    }

    #[test]
    fn accepts_empty_root_name_but_rejects_empty_rdn() {
        assert_eq!(decode_name(&[0x30, 0x00]), Ok(DirectoryName::default()));
        assert_eq!(
            decode_name(&[0x30, 0x02, 0x31, 0x00]),
            Err(DirectoryError::EmptyRelativeDistinguishedName)
        );
    }

    #[test]
    fn rejects_attribute_with_more_than_one_open_value() {
        let encoded = [
            0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a',
            0x05, 0x00,
        ];
        assert_eq!(decode_name(&encoded), Err(DirectoryError::TrailingData));
    }

    #[test]
    fn enforces_rdn_and_attribute_value_limits() {
        let encoded = [
            0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a',
        ];
        let limits = DirectoryLimits {
            max_rdns: 0,
            ..DirectoryLimits::default()
        };
        assert_eq!(
            decode_name_with_limits(&encoded, limits),
            Err(DirectoryError::ResourceLimit {
                resource: "RDN count",
                limit: 0,
            })
        );

        let limits = DirectoryLimits {
            max_attribute_value_len: 2,
            ..DirectoryLimits::default()
        };
        assert_eq!(
            decode_name_with_limits(&encoded, limits),
            Err(DirectoryError::ResourceLimit {
                resource: "attribute value length",
                limit: 2,
            })
        );
    }
}
