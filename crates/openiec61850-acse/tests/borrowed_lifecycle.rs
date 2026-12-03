//! Project-authored EXTERNAL and RLRQ/RLRE/ABRT core wire regressions.
use openiec61850_acse::*;
use openiec61850_ber::{ObjectIdentifierRef, SliceEncodeError};
fn external(payload: &[u8], reference: i64) -> BorrowedExternal<'_> {
    BorrowedExternal {
        direct_reference: Some(ObjectIdentifierRef::from_arcs(&[2, 1, 1]).unwrap()),
        indirect_reference: Some(reference),
        single_asn1_type: payload,
    }
}
#[test]
fn original_external_and_lifecycle_vectors_atomic_capacity_and_borrowed_lists() {
    let external = external(&[0x60, 0], 3);
    let values = [external];
    let information = BorrowedExternals::from_slice(&values);
    let ext = [0x28, 11, 6, 2, 0x51, 1, 2, 1, 3, 0xa0, 2, 0x60, 0];
    let request = BorrowedReleaseRequest {
        reason: Some(ReleaseRequestReason::Normal),
        user_information: information,
    };
    let expected = [
        0x62, 18, 0x80, 1, 0, 0xbe, 13, 0x28, 11, 6, 2, 0x51, 1, 2, 1, 3, 0xa0, 2, 0x60, 0,
    ];
    for capacity in 0..expected.len() {
        let mut output = [0xa5; 64];
        assert_eq!(
            encode_release_request_into(request, &mut output[..capacity]),
            Err(AcseSliceError::Output(SliceEncodeError::BufferTooSmall {
                required: expected.len()
            }))
        );
        assert_eq!(output, [0xa5; 64]);
    }
    let mut output = [0xa5; 64];
    let size = encode_release_request_into(request, &mut output).unwrap();
    assert_eq!(&output[..size], expected);
    assert!(output[size..].iter().all(|byte| *byte == 0xa5));
    let decoded =
        decode_release_request_borrowed(&output[..size], DecodeLimits::default()).unwrap();
    assert_eq!(decoded, request);
    let mut iterator = decoded.user_information.iter();
    assert_eq!(iterator.len(), 1);
    assert_eq!(iterator.clone().next(), Some(external));
    let first = iterator.next().unwrap();
    assert_eq!(first.single_asn1_type.as_ptr(), output[18..].as_ptr());
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.len(), 0);
    assert!(!format!("{:?}", decoded.user_information).contains("single_asn1_type"));
    let mut output = [0xa5; 64];
    let count = encode_external_into(external, &mut output).unwrap();
    assert_eq!(&output[..count], ext);
    assert_eq!(
        decode_external_borrowed(&output[..count], DecodeLimits::default()).unwrap(),
        external
    );
    check_response_abort(information);
}
fn check_response_abort(information: BorrowedExternals<'_>) {
    let response = BorrowedReleaseResponse {
        reason: Some(ReleaseResponseReason::NotFinished),
        user_information: information,
    };
    let expected = [
        0x63, 18, 0x80, 1, 1, 0xbe, 13, 0x28, 11, 6, 2, 0x51, 1, 2, 1, 3, 0xa0, 2, 0x60, 0,
    ];
    for capacity in 0..expected.len() {
        let mut output = [0xa5; 64];
        assert!(encode_release_response_into(response, &mut output[..capacity]).is_err());
        assert_eq!(output, [0xa5; 64]);
    }
    let mut output = [0; 64];
    let count = encode_release_response_into(response, &mut output).unwrap();
    assert_eq!(&output[..count], expected);
    assert_eq!(
        decode_release_response_borrowed(&output[..count], DecodeLimits::default()).unwrap(),
        response
    );
    let abort = BorrowedAbort {
        source: AbortSource::User,
        diagnostic: Some(AbortDiagnostic::ProtocolError),
        user_information: information,
    };
    let expected = [
        0x64, 21, 0x80, 1, 0, 0x81, 1, 2, 0xbe, 13, 0x28, 11, 6, 2, 0x51, 1, 2, 1, 3, 0xa0, 2,
        0x60, 0,
    ];
    for capacity in 0..expected.len() {
        let mut output = [0xa5; 64];
        assert!(encode_abort_into(abort, &mut output[..capacity]).is_err());
        assert_eq!(output, [0xa5; 64]);
    }
    let count = encode_abort_into(abort, &mut output).unwrap();
    assert_eq!(&output[..count], expected);
    assert_eq!(
        decode_abort_borrowed(&output[..count], DecodeLimits::default()).unwrap(),
        abort
    );
}
#[test]
fn long_lengths_integer_extremes_and_wire_reencoding() {
    for length in [0, 1, 127, 128, 255, 256, 65_536] {
        let payload = vec![0x5a; length];
        let values = [
            external(&payload, i64::MIN),
            BorrowedExternal {
                direct_reference: None,
                indirect_reference: Some(i64::MAX),
                single_asn1_type: &[],
            },
        ];
        let request = BorrowedReleaseRequest {
            reason: None,
            user_information: BorrowedExternals::from_slice(&values),
        };
        let mut output = vec![0xa5; length + 128];
        let count = encode_release_request_into(request, &mut output).unwrap();
        let decoded =
            decode_release_request_borrowed(&output[..count], DecodeLimits::default()).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(
            decoded
                .user_information
                .iter()
                .nth(1)
                .unwrap()
                .indirect_reference,
            Some(i64::MAX)
        );
        let mut copied = vec![0; output.len()];
        let second = encode_release_request_into(decoded, &mut copied).unwrap();
        assert_eq!(&copied[..second], &output[..count]);
        assert!(output[count..].iter().all(|byte| *byte == 0xa5));
        assert!(
            decode_release_request_borrowed(
                &output[..count],
                DecodeLimits {
                    max_apdu_size: count - 1,
                    ..DecodeLimits::default()
                }
            )
            .is_err()
        );
        assert!(
            decode_release_request_borrowed(
                &output[..count],
                DecodeLimits {
                    max_user_information_values: 1,
                    ..DecodeLimits::default()
                }
            )
            .is_err()
        );
    }
}
#[test]
fn complete_information_preflight_rejects_late_errors_and_zero_quota() {
    let good = [0x28, 2, 0xa0, 0];
    let bad = [0x28, 2, 0xa1, 0];
    let mut input = good.to_vec();
    input.extend_from_slice(&bad);
    assert!(BorrowedExternals::new(&input, DecodeLimits::default()).is_err());
    assert!(
        BorrowedExternals::new(
            &good,
            DecodeLimits {
                max_user_information_values: 0,
                ..DecodeLimits::default()
            }
        )
        .is_err()
    );
    assert_eq!(
        BorrowedExternals::new(&[], DecodeLimits::default()),
        Err(AcseError::EmptyUserInformation)
    );
    let inputs: &[&[u8]] = &[
        &[0x28, 6, 6, 2, 0x80, 1, 0xa0, 0],
        &[0x28, 4, 0xa0, 0, 5, 0],
        &[0x28, 0],
        &[0x28, 2, 0xa0, 0, 0],
        &[0x28, 5, 2, 1, 0, 0x81, 0],
    ];
    for input in inputs {
        assert!(
            decode_external_borrowed(input, DecodeLimits::default()).is_err(),
            "{input:?}"
        );
    }
}
#[test]
fn duplicate_fields_unknown_enums_and_empty_information_are_rejected() {
    let requests: &[&[u8]] = &[
        &[0x62, 2, 0xbe, 0],
        &[0x62, 6, 0x80, 1, 0, 0x80, 1, 0],
        &[0x62, 3, 0x80, 1, 2],
        &[0x62, 0, 0],
        &[0x62, 2, 0x81, 0],
        &[
            0x62, 12, 0xbe, 4, 0x28, 2, 0xa0, 0, 0xbe, 4, 0x28, 2, 0xa0, 0,
        ],
    ];
    for input in requests {
        assert!(decode_release_request_borrowed(input, DecodeLimits::default()).is_err());
    }
    let aborts: &[&[u8]] = &[
        &[0x64, 0],
        &[0x64, 3, 0x80, 1, 2],
        &[0x64, 6, 0x80, 1, 0, 0x81, 1, 0],
        &[0x64, 6, 0x80, 1, 0, 0x80, 1, 0],
        &[0x64, 9, 0x80, 1, 0, 0x81, 1, 2, 0x81, 1, 2],
        &[0x64, 5, 0x80, 1, 0, 0xbe, 0],
        &[0x64, 3, 0x80, 1, 0, 0],
    ];
    for input in aborts {
        assert!(decode_abort_borrowed(input, DecodeLimits::default()).is_err());
    }
    let empty = decode_release_request_borrowed(&[0x62, 0], DecodeLimits::default()).unwrap();
    assert!(empty.user_information.is_empty());
    assert_eq!(empty.reason, None);
}
#[cfg(feature = "alloc")]
#[test]
fn owned_append_and_decoding_share_core_lifecycle_profile() {
    let values = [external(&[0x60, 0], 3)];
    let information = BorrowedExternals::from_slice(&values);
    let owned = information.to_owned();
    let mut output = [0; 64];
    let count = encode_release_request_into(
        BorrowedReleaseRequest {
            reason: Some(ReleaseRequestReason::Urgent),
            user_information: information,
        },
        &mut output,
    )
    .unwrap();
    let mut appended = vec![0xa5];
    encode_release_request(
        ReleaseRequest {
            reason: Some(ReleaseRequestReason::Urgent),
            user_information: &owned,
        },
        &mut appended,
    )
    .unwrap();
    assert_eq!(appended[0], 0xa5);
    assert_eq!(&appended[1..], &output[..count]);
    assert_eq!(
        decode_release_request(&output[..count])
            .unwrap()
            .user_information,
        owned
    );
    let mut appended = vec![0xa5];
    encode_abort(
        Abort {
            source: AbortSource::Provider,
            diagnostic: None,
            user_information: &owned,
        },
        &mut appended,
    )
    .unwrap();
    let count = encode_abort_into(
        BorrowedAbort {
            source: AbortSource::Provider,
            diagnostic: None,
            user_information: information,
        },
        &mut output,
    )
    .unwrap();
    assert_eq!(&appended[1..], &output[..count]);
    assert_eq!(
        decode_abort(&output[..count]).unwrap().user_information,
        owned
    );
}
