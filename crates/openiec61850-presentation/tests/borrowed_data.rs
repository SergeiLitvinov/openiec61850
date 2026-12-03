//! Original wire/profile inputs exercising allocation-free Presentation values.
use openiec61850_ber::{ObjectIdentifierRef, SliceEncodeError};
use openiec61850_presentation::*;
#[test]
fn single_data_wire_capacity_length_transitions_and_zero_copy_are_exact() {
    let payload = vec![0xa0; 65536].into_boxed_slice();
    let mut output = vec![0xa5; 65568].into_boxed_slice();
    for length in [0, 1, 116, 117, 118, 127, 128, 255, 256, 65536] {
        let value = PresentationData {
            context_identifier: 3,
            single_asn1_type: &payload[..length],
        };
        let required = match encode_presentation_data_into(value, &mut []) {
            Err(PresentationSliceError::Output(SliceEncodeError::BufferTooSmall { required })) => {
                required
            }
            other => panic!("unexpected {other:?}"),
        };
        output.fill(0xa5);
        assert!(encode_presentation_data_into(value, &mut output[..required - 1]).is_err());
        assert!(output.iter().all(|byte| *byte == 0xa5));
        let size = encode_presentation_data_into(value, &mut output).unwrap();
        assert_eq!(size, required);
        assert!(output[size..].iter().all(|byte| *byte == 0xa5));
        let decoded = decode_presentation_data(&output[..size]).unwrap();
        assert_eq!(decoded.single_asn1_type, &payload[..length]);
        assert_eq!(
            decoded.single_asn1_type.as_ptr(),
            output[size - length..].as_ptr()
        );
        let values =
            BorrowedPresentationValues::new(&output[..size], DecodeLimits::default()).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(
            values.clone().next().unwrap().value,
            PresentationValue::SingleAsn1Type(&payload[..length])
        );
    }
    let mut bytes = [0xa5; 16];
    let size = encode_presentation_data_into(
        PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0xa0, 0],
        },
        &mut bytes,
    )
    .unwrap();
    assert_eq!(
        &bytes[..size],
        &[0x61, 9, 0x30, 7, 2, 1, 3, 0xa0, 2, 0xa0, 0]
    );
    for capacity in 0..size {
        bytes.fill(0xa5);
        assert!(
            encode_presentation_data_into(
                PresentationData {
                    context_identifier: 3,
                    single_asn1_type: &[0xa0, 0]
                },
                &mut bytes[..capacity]
            )
            .is_err()
        );
        assert_eq!(bytes, [0xa5; 16]);
    }
}
fn values() -> [BorrowedPresentationDataValue<'static>; 3] {
    [
        BorrowedPresentationDataValue {
            transfer_syntax: Some(ObjectIdentifierRef::from_arcs(&[2, 1, 1]).unwrap()),
            context_identifier: 1,
            value: PresentationValue::SingleAsn1Type(&[0xa0, 0]),
        },
        BorrowedPresentationDataValue {
            transfer_syntax: None,
            context_identifier: 3,
            value: PresentationValue::OctetAligned(&[0x82, 0x83]),
        },
        BorrowedPresentationDataValue {
            transfer_syntax: None,
            context_identifier: 5,
            value: PresentationValue::Arbitrary {
                unused_bits: 3,
                bytes: &[0xf8],
            },
        },
    ]
}
#[test]
fn all_pdv_alternatives_and_explicit_oid_share_borrowed_storage_and_limits() {
    let values = values();
    let mut output = [0xa5; 128];
    let size = encode_fully_encoded_data_into(&values, &mut output).unwrap();
    let parsed = BorrowedPresentationValues::new(&output[..size], DecodeLimits::default()).unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed.clone().collect::<Vec<_>>(), values);
    let mut parsed = parsed;
    let first = parsed.next().unwrap();
    assert_eq!(
        first.transfer_syntax.unwrap().arcs().collect::<Vec<_>>(),
        [2, 1, 1]
    );
    assert_eq!(parsed.len(), 2);
    assert!(decode_presentation_data(&output[..size]).is_err());
    for limits in [
        DecodeLimits {
            max_pdu_size: size - 1,
            ..Default::default()
        },
        DecodeLimits {
            max_pdvs: 2,
            ..Default::default()
        },
    ] {
        assert!(matches!(
            BorrowedPresentationValues::new(&output[..size], limits),
            Err(PresentationError::ResourceLimitExceeded { .. })
        ));
    }
    assert!(parsed.next().is_some());
    assert!(parsed.next().is_some());
    assert_eq!(parsed.len(), 0);
    assert_eq!(parsed.next(), None);
    assert_eq!(parsed.next(), None);
    for capacity in 0..size {
        let mut output = [0xa5; 128];
        assert_eq!(
            encode_fully_encoded_data_into(&values, &mut output[..capacity]),
            Err(PresentationSliceError::Output(
                SliceEncodeError::BufferTooSmall { required: size }
            ))
        );
        assert_eq!(output, [0xa5; 128]);
    }
}
#[test]
fn malformed_values_and_late_bad_pdv_do_not_publish_partial_output_or_iterator() {
    let mut output = [0xa5; 128];
    assert!(encode_fully_encoded_data_into(&[], &mut output).is_err());
    for value in [
        PresentationValue::Arbitrary {
            unused_bits: 8,
            bytes: &[0],
        },
        PresentationValue::Arbitrary {
            unused_bits: 1,
            bytes: &[],
        },
        PresentationValue::Arbitrary {
            unused_bits: 1,
            bytes: &[1],
        },
    ] {
        let mut list = values();
        list[2].value = value;
        assert_eq!(
            encode_fully_encoded_data_into(&list, &mut output),
            Err(PresentationSliceError::Invalid(
                PresentationError::InvalidBitString
            ))
        );
        assert_eq!(output, [0xa5; 128]);
    }
    let mut list = values();
    list[2].context_identifier = 0;
    assert!(encode_fully_encoded_data_into(&list, &mut output).is_err());
    assert_eq!(output, [0xa5; 128]);
    let size = encode_fully_encoded_data_into(&values(), &mut output).unwrap();
    output[size - 1] |= 1; // bad padding in the final PDV, after two valid entries
    assert!(matches!(
        BorrowedPresentationValues::new(&output[..size], DecodeLimits::default()),
        Err(PresentationError::InvalidBitString)
    ));
    for bad in [
        &[0x61, 0][..],
        &[0x61, 2, 0x30, 0],
        &[0x61, 0, 0],
        &[0x61, 0x80, 0, 0],
        &[0x61, 9, 0x30, 7, 6, 2, 0x80, 0, 2, 1, 1],
    ] {
        assert!(BorrowedPresentationValues::new(bad, DecodeLimits::default()).is_err());
    }
}
#[test]
fn simply_encoded_data_and_provider_abort_preserve_wire_validation_and_capacity() {
    let mut output = [0xa5; 32];
    let size = encode_simply_encoded_data_into(&[0x81, 0x82], &mut output).unwrap();
    assert_eq!(&output[..size], &[0x40, 2, 0x81, 0x82]);
    assert_eq!(
        decode_simply_encoded_data(&output[..size]).unwrap(),
        [0x81, 0x82]
    );
    for abort in [
        ProviderAbort::default(),
        ProviderAbort {
            reason: Some(AbortReason::UnexpectedPpdu),
            event_identifier: Some(32),
        },
    ] {
        output.fill(0xa5);
        let size = encode_provider_abort_into(abort, &mut output).unwrap();
        assert_eq!(decode_provider_abort(&output[..size]).unwrap(), abort);
        for capacity in 0..size {
            output.fill(0xa5);
            assert_eq!(
                encode_provider_abort_into(abort, &mut output[..capacity]),
                Err(PresentationSliceError::Output(
                    SliceEncodeError::BufferTooSmall { required: size }
                ))
            );
            assert_eq!(output, [0xa5; 32]);
        }
    }
    for invalid in [-1, 33, i64::MAX] {
        assert!(
            encode_provider_abort_into(
                ProviderAbort {
                    reason: None,
                    event_identifier: Some(invalid)
                },
                &mut output
            )
            .is_err()
        );
        assert_eq!(output, [0xa5; 32]);
    }
}
#[cfg(feature = "alloc")]
#[test]
fn owned_data_pdv_and_abort_append_identical_bytes_and_share_errors() {
    let mut output = [0; 128];
    let mut owned = vec![0xaa];
    let borrowed = values();
    let values: Vec<_> = borrowed
        .iter()
        .map(|value| PresentationDataValue {
            transfer_syntax: value.transfer_syntax.map(ObjectIdentifierRef::to_owned),
            context_identifier: value.context_identifier,
            value: value.value,
        })
        .collect();
    let size = encode_fully_encoded_data_into(&borrowed, &mut output).unwrap();
    encode_fully_encoded_data(&values, &mut owned).unwrap();
    assert_eq!(&owned[1..], &output[..size]);
    assert_eq!(decode_fully_encoded_data(&output[..size]).unwrap(), values);
    owned.truncate(1);
    let data = PresentationData {
        context_identifier: i64::MAX,
        single_asn1_type: &[0xa0, 0],
    };
    let size = encode_presentation_data_into(data, &mut output).unwrap();
    encode_presentation_data(data, &mut owned).unwrap();
    assert_eq!(&owned[1..], &output[..size]);
    owned.truncate(1);
    let abort = ProviderAbort {
        reason: Some(AbortReason::InvalidPpduParameterValue),
        event_identifier: Some(32),
    };
    let size = encode_provider_abort_into(abort, &mut output).unwrap();
    encode_provider_abort(abort, &mut owned).unwrap();
    assert_eq!(&owned[1..], &output[..size]);
    owned.truncate(1);
    assert!(encode_fully_encoded_data(&[], &mut owned).is_err());
    assert_eq!(owned, [0xaa]);
}
