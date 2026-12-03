//! Core negative MMS PDU vectors, rollback, borrowed lifetimes and owned compatibility.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::error_pdu::*;

fn service() -> ServiceError<'static> {
    ServiceError {
        error_class: ErrorClass { class: 7, value: 3 },
        additional_code: None,
        additional_description: None,
        service_specific_information: None,
    }
}
fn encode_error(
    cancel: bool,
    pdu: ConfirmedErrorPdu<'_>,
    limits: ErrorPduLimits,
    output: &mut [u8],
) -> Result<usize, ErrorPduSliceError> {
    if cancel {
        encode_cancel_error_into(pdu, limits, output)
    } else {
        encode_confirmed_error_into(pdu, limits, output)
    }
}
fn decode_error(
    cancel: bool,
    input: &[u8],
    limits: ErrorPduLimits,
) -> Result<ConfirmedErrorPdu<'_>, ErrorPduError> {
    if cancel {
        decode_cancel_error_with_limits(input, limits)
    } else {
        decode_confirmed_error_with_limits(input, limits)
    }
}
#[test]
fn canonical_negative_vectors_and_all_short_capacities() {
    let pdu = ConfirmedErrorPdu {
        invoke_id: 1,
        modifier_position: None,
        service_error: service(),
    };
    for cancel in [false, true] {
        let mut expected = [0xa2, 10, 0x80, 1, 1, 0xa2, 5, 0xa0, 3, 0x87, 1, 3];
        if cancel {
            expected[0] = 0xa7;
            expected[5] = 0xa1;
        }
        for capacity in 0..expected.len() {
            let mut output = [0xa5; 64];
            assert_eq!(
                encode_error(
                    cancel,
                    pdu,
                    ErrorPduLimits::default(),
                    &mut output[..capacity]
                ),
                Err(ErrorPduSliceError::Output(
                    SliceEncodeError::BufferTooSmall {
                        required: expected.len()
                    }
                ))
            );
            assert_eq!(output, [0xa5; 64]);
        }
        let mut output = [0xa5; 64];
        let n = encode_error(cancel, pdu, ErrorPduLimits::default(), &mut output).unwrap();
        assert_eq!(&output[..n], expected);
        assert!(output[n..].iter().all(|b| *b == 0xa5));
        assert_eq!(
            decode_error(cancel, &output[..n], ErrorPduLimits::default()),
            Ok(pdu)
        );
    }
}
#[test]
fn cancel_and_reject_extremes_capacity_and_owned_wire() {
    for id in [0, 1, 127, 128, u32::MAX] {
        let mut output = [0xa5; 32];
        let n = encode_cancel_request_into(id, &mut output).unwrap();
        assert_eq!(decode_cancel_request(&output[..n]), Ok(id));
        for capacity in 0..n {
            let mut short = [0xa5; 32];
            assert_eq!(
                encode_cancel_request_into(id, &mut short[..capacity]),
                Err(SliceEncodeError::BufferTooSmall { required: n })
            );
            assert_eq!(
                encode_cancel_response_into(id, &mut short[..capacity]),
                Err(SliceEncodeError::BufferTooSmall { required: n })
            );
            assert_eq!(short, [0xa5; 32]);
        }
        #[cfg(feature = "alloc")]
        {
            let mut owned = vec![42];
            encode_cancel_request(id, &mut owned);
            assert_eq!(&owned[1..], &output[..n]);
        }
        let n = encode_cancel_response_into(id, &mut output).unwrap();
        assert_eq!(decode_cancel_response(&output[..n]), Ok(id));
        assert!(output[n..].iter().all(|b| *b == 0xa5));
        #[cfg(feature = "alloc")]
        {
            let mut owned = vec![42];
            encode_cancel_response(id, &mut owned);
            assert_eq!(&owned[1..], &output[..n]);
        }
    }
    for kind in 1..=11 {
        for id in [None, Some(0), Some(u32::MAX)] {
            for value in [i64::MIN, -1, 0, i64::MAX] {
                let pdu = RejectPdu {
                    original_invoke_id: id,
                    reason: RejectReason {
                        pdu_type: kind,
                        value,
                    },
                };
                let mut output = [0xa5; 32];
                let n = encode_reject_into(pdu, &mut output).unwrap();
                assert_eq!(decode_reject(&output[..n]), Ok(pdu));
                assert!(output[n..].iter().all(|b| *b == 0xa5));
                for capacity in 0..n {
                    let mut short = [0xa5; 32];
                    assert_eq!(
                        encode_reject_into(pdu, &mut short[..capacity]),
                        Err(ErrorPduSliceError::Output(
                            SliceEncodeError::BufferTooSmall { required: n }
                        ))
                    );
                    assert_eq!(short, [0xa5; 32]);
                }
                #[cfg(feature = "alloc")]
                {
                    let mut owned = vec![42];
                    encode_reject(pdu, &mut owned).unwrap();
                    assert_eq!(&owned[1..], &output[..n]);
                }
            }
        }
    }
}
#[test]
fn error_classes_optional_lengths_and_borrowed_identity() {
    for class in 0..=12 {
        for length in [0, 127, 128, 255, 256, 1024] {
            let description = vec![b'X'; length];
            let information = vec![0xff; length]; // Preserved opaque contents, not decoded here.
            let error = ServiceError {
                error_class: ErrorClass {
                    class,
                    value: i64::MIN,
                },
                additional_code: Some(i64::MAX),
                additional_description: Some(&description),
                service_specific_information: Some(&information),
            };
            for cancel in [false, true] {
                let pdu = ConfirmedErrorPdu {
                    invoke_id: u32::MAX,
                    modifier_position: if cancel { None } else { Some(u32::MAX) },
                    service_error: error,
                };
                let mut output = vec![0xa5; length * 2 + 100];
                let limits = ErrorPduLimits {
                    max_pdu_size: output.len(),
                    max_description_length: length,
                    max_service_specific_length: length,
                };
                let n = encode_error(cancel, pdu, limits, &mut output).unwrap();
                let decoded = decode_error(cancel, &output[..n], limits).unwrap();
                assert_eq!(decoded, pdu);
                let start = output.as_ptr() as usize;
                for bytes in [
                    decoded.service_error.additional_description.unwrap(),
                    decoded.service_error.service_specific_information.unwrap(),
                ] {
                    let ptr = bytes.as_ptr() as usize;
                    assert!(ptr >= start && ptr + bytes.len() <= start + n);
                }
                assert!(output[n..].iter().all(|b| *b == 0xa5));
                let mut short = vec![0xa5; n];
                assert_eq!(
                    encode_error(cancel, pdu, limits, &mut short[..n - 1]),
                    Err(ErrorPduSliceError::Output(
                        SliceEncodeError::BufferTooSmall { required: n }
                    ))
                );
                assert!(short.iter().all(|b| *b == 0xa5));
                #[cfg(feature = "alloc")]
                {
                    let mut owned = vec![42];
                    if cancel {
                        encode_cancel_error(pdu, &mut owned).unwrap();
                    } else {
                        encode_confirmed_error(pdu, &mut owned).unwrap();
                    }
                    assert_eq!(&owned[1..], &output[..n]);
                }
            }
        }
    }
}
#[test]
fn quota_errors_preserve_every_byte() {
    let error = ServiceError {
        additional_description: Some(b"NO"),
        service_specific_information: Some(&[1, 2]),
        ..service()
    };
    let pdu = ConfirmedErrorPdu {
        invoke_id: 1,
        modifier_position: None,
        service_error: error,
    };
    for cancel in [false, true] {
        let mut valid = [0; 128];
        let n = encode_error(cancel, pdu, ErrorPduLimits::default(), &mut valid).unwrap();
        for (limits, expected) in [
            (
                ErrorPduLimits {
                    max_pdu_size: n - 1,
                    ..ErrorPduLimits::default()
                },
                ErrorPduError::ResourceLimitExceeded {
                    resource: "error PDU size",
                    limit: n - 1,
                },
            ),
            (
                ErrorPduLimits {
                    max_description_length: 1,
                    ..ErrorPduLimits::default()
                },
                ErrorPduError::ResourceLimitExceeded {
                    resource: "error description length",
                    limit: 1,
                },
            ),
            (
                ErrorPduLimits {
                    max_service_specific_length: 1,
                    ..ErrorPduLimits::default()
                },
                ErrorPduError::ResourceLimitExceeded {
                    resource: "service-specific information length",
                    limit: 1,
                },
            ),
        ] {
            let mut output = [0xa5; 128];
            assert_eq!(
                encode_error(cancel, pdu, limits, &mut output),
                Err(ErrorPduSliceError::Invalid(expected.clone()))
            );
            assert_eq!(output, [0xa5; 128]);
            assert_eq!(decode_error(cancel, &valid[..n], limits), Err(expected));
        }
    }
}
#[test]
fn semantic_errors_preserve_empty_and_large_output() {
    let error = ServiceError {
        additional_description: Some(b"NO"),
        service_specific_information: Some(&[1, 2]),
        ..service()
    };
    let pdu = ConfirmedErrorPdu {
        invoke_id: 1,
        modifier_position: None,
        service_error: error,
    };
    for cancel in [false, true] {
        for (error, expected) in [
            (
                ServiceError {
                    error_class: ErrorClass {
                        class: 13,
                        value: 0,
                    },
                    ..error
                },
                ErrorPduError::InvalidErrorClass(13),
            ),
            (
                ServiceError {
                    additional_description: Some(b"bad\x7f"),
                    ..error
                },
                ErrorPduError::InvalidVisibleString,
            ),
        ] {
            let invalid = ConfirmedErrorPdu {
                service_error: error,
                ..pdu
            };
            let mut output = [0xa5; 128];
            assert_eq!(
                encode_error(cancel, invalid, ErrorPduLimits::default(), &mut output),
                Err(ErrorPduSliceError::Invalid(expected.clone()))
            );
            assert_eq!(
                encode_error(cancel, invalid, ErrorPduLimits::default(), &mut output[..0]),
                Err(ErrorPduSliceError::Invalid(expected.clone()))
            );
            assert_eq!(output, [0xa5; 128]);
            #[cfg(feature = "alloc")]
            {
                let mut owned = vec![42];
                let actual = if cancel {
                    encode_cancel_error(invalid, &mut owned)
                } else {
                    encode_confirmed_error(invalid, &mut owned)
                };
                assert_eq!(actual, Err(expected));
                assert_eq!(owned, [42]);
            }
        }
    }
}
#[test]
fn modifier_and_reject_choice_validation_priority() {
    let error = ServiceError {
        additional_description: Some(b"NO"),
        service_specific_information: Some(&[1, 2]),
        ..service()
    };
    let pdu = ConfirmedErrorPdu {
        invoke_id: 1,
        modifier_position: None,
        service_error: error,
    };
    let mut output = [0xa5; 128];
    let invalid = ConfirmedErrorPdu {
        modifier_position: Some(0),
        service_error: ServiceError {
            error_class: ErrorClass {
                class: 13,
                value: 0,
            },
            ..error
        },
        ..pdu
    };
    assert_eq!(
        encode_cancel_error_into(invalid, ErrorPduLimits::default(), &mut output),
        Err(ErrorPduSliceError::Invalid(
            ErrorPduError::UnexpectedModifierPosition
        ))
    );
    for kind in [0, 12, 255] {
        assert_eq!(
            encode_reject_into(
                RejectPdu {
                    original_invoke_id: None,
                    reason: RejectReason {
                        pdu_type: kind,
                        value: 0
                    }
                },
                &mut output
            ),
            Err(ErrorPduSliceError::Invalid(
                ErrorPduError::InvalidRejectReason(u32::from(kind))
            ))
        );
    }
    assert_eq!(output, [0xa5; 128]);
}
#[test]
fn conclude_standard_and_explicit_compatibility_capacity_quotas() {
    let error = ServiceError {
        error_class: ErrorClass { class: 9, value: 1 },
        ..service()
    };
    let standard = [0xad, 5, 0xa0, 3, 0x89, 1, 1];
    for encoding in [
        ConcludeErrorEncoding::Standard,
        ConcludeErrorEncoding::PrimitiveTagCompatibility,
    ] {
        let mut output = [0xa5; 64];
        for capacity in 0..standard.len() {
            assert_eq!(
                encode_conclude_error_with_encoding_into(
                    error,
                    ErrorPduLimits::default(),
                    encoding,
                    &mut output[..capacity]
                ),
                Err(ErrorPduSliceError::Output(
                    SliceEncodeError::BufferTooSmall {
                        required: standard.len()
                    }
                ))
            );
            assert_eq!(output, [0xa5; 64]);
        }
        let n = encode_conclude_error_with_encoding_into(
            error,
            ErrorPduLimits::default(),
            encoding,
            &mut output,
        )
        .unwrap();
        assert_eq!(&output[1..n], &standard[1..]);
        assert_eq!(
            output[0],
            if encoding == ConcludeErrorEncoding::Standard {
                0xad
            } else {
                0x8d
            }
        );
        assert!(output[n..].iter().all(|b| *b == 0xa5));
        if encoding == ConcludeErrorEncoding::Standard {
            assert_eq!(
                decode_conclude_error(&output[..n], ErrorPduLimits::default()),
                Ok(error)
            );
        } else {
            assert!(decode_conclude_error(&output[..n], ErrorPduLimits::default()).is_err());
        }
        #[cfg(feature = "alloc")]
        {
            let mut owned = vec![42];
            encode_conclude_error_with_encoding(
                error,
                ErrorPduLimits::default(),
                encoding,
                &mut owned,
            )
            .unwrap();
            assert_eq!(&owned[1..], &output[..n]);
        }
        let mut failed = [0xa5; 64];
        let limits = ErrorPduLimits {
            max_pdu_size: n - 1,
            ..ErrorPduLimits::default()
        };
        assert_eq!(
            encode_conclude_error_with_encoding_into(error, limits, encoding, &mut failed),
            Err(ErrorPduSliceError::Invalid(
                ErrorPduError::ResourceLimitExceeded {
                    resource: "Conclude error PDU",
                    limit: n - 1
                }
            ))
        );
        assert_eq!(failed, [0xa5; 64]);
    }
    let mut output = [0xa5; 64];
    let invalid = ServiceError {
        error_class: ErrorClass { class: 9, value: 2 },
        additional_description: Some(b"\xff"),
        ..error
    };
    assert_eq!(
        encode_conclude_error_into(invalid, ErrorPduLimits::default(), &mut output),
        Err(ErrorPduSliceError::Invalid(
            ErrorPduError::InvalidConcludeErrorCode(2)
        ))
    );
    assert_eq!(output, [0xa5; 64]);
}
#[test]
fn strict_decoders_reject_missing_duplicate_reordered_and_trailing_fields() {
    for wire in [
        &[0xad, 0][..],
        &[0xad, 5, 0xa0, 3, 0x89, 1, 2],
        &[0x8d, 5, 0xa0, 3, 0x89, 1, 1],
        &[0xad, 8, 0x81, 1, 1, 0xa0, 3, 0x89, 1, 1],
        &[0xad, 10, 0xa0, 3, 0x89, 1, 1, 0xa0, 3, 0x89, 1, 1],
    ] {
        assert!(decode_conclude_error(wire, ErrorPduLimits::default()).is_err());
    }
    let mut output = [0; 64];
    let pdu = ConfirmedErrorPdu {
        invoke_id: 1,
        modifier_position: None,
        service_error: service(),
    };
    let n = encode_confirmed_error_into(pdu, ErrorPduLimits::default(), &mut output).unwrap();
    for length in 0..n {
        assert!(decode_confirmed_error(&output[..length]).is_err());
    }
    assert!(decode_confirmed_error(&output[..=n]).is_err());
    output[9] = 0x8d;
    assert_eq!(
        decode_confirmed_error(&output[..n]),
        Err(ErrorPduError::InvalidErrorClass(13))
    );
    assert!(decode_cancel_request(&[0x85, 1, 0xff]).is_err());
    assert!(decode_cancel_response(&[0x86, 1, 1, 0]).is_err());
    assert!(decode_reject(&[0xa4, 0]).is_err());
    assert!(decode_reject(&[0xa4, 3, 0x8c, 1, 0]).is_err());
}
