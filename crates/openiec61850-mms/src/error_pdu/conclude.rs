//! Conclude-ErrorPDU codecs; ISO 9506-2:2003 7.4.1, 8.3; PROVISIONAL.
#[cfg(feature = "alloc")]
use super::ErrorClass;
use super::{
    Class, ERROR_CLASS, ErrorPduError, ErrorPduLimits, ServiceError, Tag, decode_service_error,
    decode_tlv,
};
#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
/// Outbound Conclude-Error tag encoding; incoming decoding remains strict BER.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConcludeErrorEncoding {
    /// Standard constructed context tag 13 (AD) for the implicit ServiceError SEQUENCE.
    #[default]
    Standard,
    /// Explicit non-standard primitive tag 13 (8D), retaining the ServiceError body.
    /// Use only for peers verified to require this tag; never selected automatically.
    PrimitiveTagCompatibility,
}

pub(super) const CONCLUDE_ERROR: Tag = Tag::new(Class::ContextSpecific, true, 13);

/// Owned ServiceError detached from the receive buffer.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct OwnedServiceError {
    /// Standard error class and code.
    pub error_class: ErrorClass,
    /// Optional implementation-specific numeric code.
    pub additional_code: Option<i64>,
    /// Optional bounded description octets.
    pub additional_description: Option<Vec<u8>>,
    /// Optional bounded opaque service-specific information.
    pub service_specific_information: Option<Vec<u8>>,
}
#[cfg(feature = "alloc")]
impl core::fmt::Debug for OwnedServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug = f.debug_struct("OwnedServiceError");
        ServiceError {
            error_class: self.error_class,
            additional_code: self.additional_code,
            additional_description: self.additional_description.as_deref(),
            service_specific_information: self.service_specific_information.as_deref(),
        }
        .debug_fields(&mut debug);
        debug.finish()
    }
}
#[cfg(feature = "alloc")]
impl From<ServiceError<'_>> for OwnedServiceError {
    fn from(value: ServiceError<'_>) -> Self {
        Self {
            error_class: value.error_class,
            additional_code: value.additional_code,
            additional_description: value.additional_description.map(<[u8]>::to_vec),
            service_specific_information: value.service_specific_information.map(<[u8]>::to_vec),
        }
    }
}

/// Encodes Conclude-ErrorPDU (implicit context tag 13, no invoke ID) atomically.
///
/// # Errors
/// Invalid ServiceError fields or configured limits leave output unchanged.
#[cfg(feature = "alloc")]
pub fn encode_conclude_error(
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
    output: &mut Vec<u8>,
) -> Result<(), ErrorPduError> {
    encode_conclude_error_with_encoding(error, limits, ConcludeErrorEncoding::Standard, output)
}

/// Encodes a refusal with an explicitly selected outbound compatibility mode.
/// Standard BER is used unless PrimitiveTagCompatibility is explicitly supplied.
///
/// # Errors
/// Invalid fields or limits leave output unchanged in either mode.
#[cfg(feature = "alloc")]
pub fn encode_conclude_error_with_encoding(
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
    encoding: ConcludeErrorEncoding,
    output: &mut Vec<u8>,
) -> Result<(), ErrorPduError> {
    crate::writer::append(output, |writer| {
        super::borrowed::encode_conclude(error, limits, encoding, writer)
    })
    .map_err(Into::into)
}

/// Decodes one bounded Conclude-ErrorPDU; no ConfirmedError or invoke-ID wrapper.
/// The mandatory class precedes optional fields in ASN.1 SEQUENCE order.
///
/// # Errors
/// Rejects malformed/trailing/duplicate/reordered fields and exceeded bounds.
pub fn decode_conclude_error(
    input: &[u8],
    limits: ErrorPduLimits,
) -> Result<ServiceError<'_>, ErrorPduError> {
    if input.len() > limits.max_pdu_size {
        return Err(ErrorPduError::ResourceLimitExceeded {
            resource: "Conclude error PDU",
            limit: limits.max_pdu_size,
        });
    }
    let error = decode_service_error(input, CONCLUDE_ERROR, limits)?;
    validate_conclude_code(error)?;
    let (pdu, _) = decode_tlv(input)?;
    let mut fields = pdu.value;
    let mut previous = None;
    while !fields.is_empty() {
        let (field, rest) = decode_tlv(fields)?;
        if previous.is_some_and(|tag| field.tag.number <= tag)
            || (previous.is_none() && field.tag != ERROR_CLASS)
        {
            return Err(ErrorPduError::MissingField("ordered ServiceError fields"));
        }
        previous = Some(field.tag.number);
        fields = rest;
    }
    Ok(error)
}

pub(super) fn validate_conclude_code(error: ServiceError<'_>) -> Result<(), ErrorPduError> {
    if error.error_class.class == 9 && !matches!(error.error_class.value, 0 | 1) {
        return Err(ErrorPduError::InvalidConcludeErrorCode(
            error.error_class.value,
        ));
    }
    Ok(())
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    const REFUSAL: &[u8] = &[0xad, 5, 0xa0, 3, 0x89, 1, 1];
    #[test]
    fn conclude_error_matches_normative_fixed_vector_without_invoke_id() {
        let error = decode_conclude_error(REFUSAL, ErrorPduLimits::default()).unwrap();
        assert_eq!(error.error_class, ErrorClass { class: 9, value: 1 });
        let mut encoded = vec![];
        encode_conclude_error(error, ErrorPduLimits::default(), &mut encoded).unwrap();
        assert_eq!(encoded, REFUSAL);
    }
    #[test]
    fn primitive_tag_requires_explicit_encoding_and_is_never_accepted_by_strict_decoder() {
        let error = decode_conclude_error(REFUSAL, ErrorPduLimits::default()).unwrap();
        let mut output = vec![0x55];
        encode_conclude_error_with_encoding(
            error,
            ErrorPduLimits::default(),
            ConcludeErrorEncoding::PrimitiveTagCompatibility,
            &mut output,
        )
        .unwrap();
        assert_eq!(output, [0x55, 0x8d, 5, 0xa0, 3, 0x89, 1, 1]);
        assert!(decode_conclude_error(&output[1..], ErrorPduLimits::default()).is_err());
        let original = output.clone();
        assert!(
            encode_conclude_error_with_encoding(
                error,
                ErrorPduLimits {
                    max_pdu_size: 6,
                    ..ErrorPduLimits::default()
                },
                ConcludeErrorEncoding::PrimitiveTagCompatibility,
                &mut output
            )
            .is_err()
        );
        assert_eq!(output, original);
        assert_eq!(
            ConcludeErrorEncoding::default(),
            ConcludeErrorEncoding::Standard
        );
    }

    #[test]
    fn conclude_error_rejects_malformed_duplicate_reordered_and_trailing_fields() {
        for wire in [
            &[0xad, 0][..],
            &[0xad, 5, 0xa0, 3, 0x89, 1, 2],
            &[0x8d, 5, 0xa0, 3, 0x89, 1, 1],
            &[0xad, 5, 0xa0, 3, 0xa9, 1, 1],
            &[0xad, 5, 0xa0, 3, 0x8d, 1, 1],
            &[0xad, 8, 0x81, 1, 1, 0xa0, 3, 0x89, 1, 1],
            &[0xad, 10, 0xa0, 3, 0x89, 1, 1, 0xa0, 3, 0x89, 1, 1],
        ] {
            assert!(
                decode_conclude_error(wire, ErrorPduLimits::default()).is_err(),
                "{wire:?}"
            );
        }
        for length in 0..REFUSAL.len() {
            assert!(decode_conclude_error(&REFUSAL[..length], ErrorPduLimits::default()).is_err());
        }
        let mut trailing = REFUSAL.to_vec();
        trailing.push(0);
        assert!(decode_conclude_error(&trailing, ErrorPduLimits::default()).is_err());
    }
    #[test]
    fn conclude_error_enforces_bounds_and_owns_optional_details() {
        let wire = [
            0xad, 12, 0xa0, 3, 0x89, 1, 1, 0x81, 1, 42, 0x82, 2, b'N', b'O',
        ];
        let limits = ErrorPduLimits {
            max_pdu_size: wire.len(),
            max_description_length: 2,
            max_service_specific_length: 0,
        };
        let value = decode_conclude_error(&wire, limits).unwrap();
        let owned = OwnedServiceError::from(value);
        assert_eq!(owned.additional_code, Some(42));
        assert_eq!(owned.additional_description.as_deref(), Some(&b"NO"[..]));
        for limits in [
            ErrorPduLimits {
                max_pdu_size: wire.len() - 1,
                ..limits
            },
            ErrorPduLimits {
                max_description_length: 1,
                ..limits
            },
        ] {
            assert!(decode_conclude_error(&wire, limits).is_err());
            let mut output = vec![0x55];
            assert!(encode_conclude_error(value, limits, &mut output).is_err());
            assert_eq!(output, [0x55]);
        }
    }
}
