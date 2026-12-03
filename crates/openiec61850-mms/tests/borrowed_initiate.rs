//! Core Initiate wire, ownership, resource-limit and atomic output regressions.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::*;

fn request(bits: &[u8]) -> InitiateRequest<'_> {
    InitiateRequest {
        local_detail_calling: None,
        proposed_max_outstanding_calling: 1,
        proposed_max_outstanding_called: 2,
        proposed_nesting_level: None,
        proposed_version: 1,
        proposed_parameter_cbb: BitString {
            unused_bits: 0,
            bytes: bits,
        },
        services_supported_calling: BitString {
            unused_bits: 0,
            bytes: &[],
        },
    }
}
fn response(request: InitiateRequest<'_>) -> InitiateResponse<'_> {
    InitiateResponse {
        local_detail_called: request.local_detail_calling,
        negotiated_max_outstanding_calling: request.proposed_max_outstanding_calling,
        negotiated_max_outstanding_called: request.proposed_max_outstanding_called,
        negotiated_nesting_level: request.proposed_nesting_level,
        negotiated_version: request.proposed_version,
        negotiated_parameter_cbb: request.proposed_parameter_cbb,
        services_supported_called: request.services_supported_calling,
    }
}
#[test]
fn canonical_wire_and_all_short_buffers_are_atomic() {
    let expected = [
        0xa8, 17, 0x81, 1, 1, 0x82, 1, 2, 0xa4, 9, 0x80, 1, 1, 0x81, 1, 0, 0x82, 1, 0,
    ];
    let req = request(&[]);
    for size in 0..expected.len() {
        let mut output = [0xa5; 64];
        let error = encode_initiate_request_into(req, &mut output[..size]).unwrap_err();
        assert_eq!(
            error,
            MmsSliceError::Output(SliceEncodeError::BufferTooSmall {
                required: expected.len()
            })
        );
        assert_eq!(output, [0xa5; 64]);
        assert_eq!(
            encode_initiate_response_into(response(req), &mut output[..size]).unwrap_err(),
            error
        );
        assert_eq!(output, [0xa5; 64]);
    }
    let mut output = [0xa5; 64];
    let n = encode_initiate_request_into(req, &mut output).unwrap();
    assert_eq!(&output[..n], expected);
    assert_eq!(decode_initiate_request(&output[..n]).unwrap(), req);
    assert!(output[n..].iter().all(|b| *b == 0xa5));
    let n = encode_initiate_response_into(response(req), &mut output).unwrap();
    assert_eq!(output[0], 0xa9);
    assert_eq!(&output[1..n], &expected[1..]);
    assert_eq!(
        decode_initiate_response(&output[..n]).unwrap(),
        response(req)
    );
}
#[test]
fn long_lengths_optional_extremes_and_borrowed_identity() {
    for length in [0, 1, 126, 127, 128, 255, 256, 1024] {
        let bits = vec![0xa0; length];
        let mut req = request(&bits);
        req.local_detail_calling = Some(u32::MAX);
        req.proposed_max_outstanding_calling = u16::MAX;
        req.proposed_max_outstanding_called = 0;
        req.proposed_nesting_level = Some(u16::MAX);
        req.proposed_version = u16::MAX;
        let mut output = vec![0xa5; length + 100];
        let limits = DecodeLimits {
            max_pdu_size: output.len(),
            max_capability_octets: length,
        };
        let n = encode_initiate_request_into(req, &mut output).unwrap();
        let decoded = decode_initiate_request_with_limits(&output[..n], limits).unwrap();
        assert_eq!(decoded, req);
        let start = output.as_ptr() as usize;
        let ptr = decoded.proposed_parameter_cbb.bytes.as_ptr() as usize;
        assert!(ptr >= start && ptr + length <= start + n);
        assert!(output[n..].iter().all(|b| *b == 0xa5));
        let n = encode_initiate_response_into(response(req), &mut output).unwrap();
        assert_eq!(
            decode_initiate_response_with_limits(&output[..n], limits).unwrap(),
            response(req)
        );
        #[cfg(feature = "alloc")]
        {
            let mut owned = vec![42];
            encode_initiate_response(response(req), &mut owned).unwrap();
            assert_eq!(&owned[1..], &output[..n]);
            encode_initiate_request_into(req, &mut output).unwrap();
            owned.truncate(1);
            encode_initiate_request(req, &mut owned).unwrap();
            assert_eq!(&owned[1..], &output[..n]);
        }
    }
}
#[test]
fn invalid_early_and_late_bits_preserve_output() {
    for invalid in [
        BitString {
            unused_bits: 8,
            bytes: &[0],
        },
        BitString {
            unused_bits: 1,
            bytes: &[],
        },
        BitString {
            unused_bits: 3,
            bytes: &[1],
        },
    ] {
        for late in [false, true] {
            let mut req = request(&[0xf8]);
            if late {
                req.services_supported_calling = invalid;
            } else {
                req.proposed_parameter_cbb = invalid;
            }
            let mut output = [0xa5; 128];
            for capacity in [0, 128] {
                assert_eq!(
                    encode_initiate_request_into(req, &mut output[..capacity]),
                    Err(MmsSliceError::Invalid(MmsError::InvalidBitString))
                );
                assert_eq!(
                    encode_initiate_response_into(response(req), &mut output[..capacity]),
                    Err(MmsSliceError::Invalid(MmsError::InvalidBitString))
                );
                assert_eq!(output, [0xa5; 128]);
            }
            #[cfg(feature = "alloc")]
            {
                let mut owned = vec![1, 2, 3];
                assert_eq!(
                    encode_initiate_request(req, &mut owned),
                    Err(MmsError::InvalidBitString)
                );
                assert_eq!(
                    encode_initiate_response(response(req), &mut owned),
                    Err(MmsError::InvalidBitString)
                );
                assert_eq!(owned, [1, 2, 3]);
            }
        }
    }
}
#[test]
fn decoder_limits_padding_and_strict_framing() {
    let mut output = [0; 64];
    let n = encode_initiate_request_into(request(&[0xf8]), &mut output).unwrap();
    assert_eq!(
        decode_initiate_request_with_limits(
            &output[..n],
            DecodeLimits {
                max_pdu_size: n - 1,
                max_capability_octets: 1
            }
        ),
        Err(MmsError::ResourceLimitExceeded {
            resource: "PDU size",
            limit: n - 1
        })
    );
    assert_eq!(
        decode_initiate_request_with_limits(
            &output[..n],
            DecodeLimits {
                max_pdu_size: n,
                max_capability_octets: 0
            }
        ),
        Err(MmsError::ResourceLimitExceeded {
            resource: "capability octets",
            limit: 0
        })
    );
    assert!(decode_initiate_request(&output[..=n]).is_err());
    output[16] = 1; // Nonzero unused padding bit in the parameter capability.
    output[15] = 3;
    assert_eq!(
        decode_initiate_request(&output[..n]),
        Err(MmsError::InvalidBitString)
    );
    assert_eq!(
        decode_initiate_request_with_limits(
            &output[..n],
            DecodeLimits {
                max_pdu_size: n,
                max_capability_octets: 0
            }
        ),
        Err(MmsError::ResourceLimitExceeded {
            resource: "capability octets",
            limit: 0
        })
    );
}
#[test]
fn malformed_fields_are_rejected() {
    let wire = [
        0xa8, 17, 0x81, 1, 1, 0x82, 1, 2, 0xa4, 9, 0x80, 1, 1, 0x81, 1, 0, 0x82, 1, 0,
    ];
    let mut duplicate = wire;
    duplicate[5] = 0x81;
    assert_eq!(
        decode_initiate_request(&duplicate),
        Err(MmsError::DuplicateField("max outstanding calling"))
    );
    let mut negative = wire;
    negative[4] = 0xff;
    assert_eq!(
        decode_initiate_request(&negative),
        Err(MmsError::IntegerOutOfRange(-1))
    );
    let mut reordered = wire;
    reordered[10] = 0x81;
    assert!(matches!(
        decode_initiate_request(&reordered),
        Err(MmsError::UnexpectedTag { .. })
    ));
    assert_eq!(
        decode_initiate_request(&[0xa8, 0]),
        Err(MmsError::MissingField("initiate detail"))
    );
    assert!(decode_initiate_response(&wire).is_err());
}
