//! Project-authored ARU vectors and atomic borrowed codec regression.
use openiec61850_ber::{ObjectIdentifierRef, SliceEncodeError};
use openiec61850_presentation::*;

fn mapping(identifier: i64) -> BorrowedContextIdentifierMapping<'static> {
    BorrowedContextIdentifierMapping {
        context_identifier: identifier,
        transfer_syntax: ObjectIdentifierRef::from_arcs(&[2, 1, 1]).unwrap(),
    }
}
fn abort<'a>(contexts: &'a [BorrowedContextIdentifierMapping<'a>]) -> BorrowedUserAbort<'a> {
    BorrowedUserAbort {
        contexts: BorrowedContextMappings::from_slice(contexts),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0x64, 0],
        }),
    }
}
#[test]
fn original_vector_atomic_capacity_borrowing_and_iterators() {
    let contexts = [mapping(3)];
    let abort = abort(&contexts);
    let expected = [
        0xa0, 22, 0xa0, 9, 0x30, 7, 2, 1, 3, 6, 2, 0x51, 1, 0x61, 9, 0x30, 7, 2, 1, 3, 0xa0, 2,
        0x64, 0,
    ];
    for capacity in 0..expected.len() {
        let mut output = [0xa5; 64];
        assert_eq!(
            encode_user_abort_into(abort, &mut output[..capacity]),
            Err(PresentationSliceError::Output(
                SliceEncodeError::BufferTooSmall {
                    required: expected.len(),
                }
            ))
        );
        assert_eq!(output, [0xa5; 64]);
    }
    let mut output = [0xa5; 64];
    let size = encode_user_abort_into(abort, &mut output).unwrap();
    assert_eq!(&output[..size], expected);
    assert!(output[size..].iter().all(|value| *value == 0xa5));
    let decoded = decode_user_abort_borrowed(&output[..size], DecodeLimits::default()).unwrap();
    assert_eq!(decoded.contexts, abort.contexts);
    assert_eq!(
        decoded.user_data.unwrap().single_asn1_type.as_ptr(),
        output[22..].as_ptr()
    );
    let mut iterator = decoded.contexts.iter();
    assert_eq!(iterator.len(), 1);
    assert_eq!(iterator.clone().next(), Some(contexts[0]));
    assert_eq!(iterator.next(), Some(contexts[0]));
    assert_eq!(iterator.len(), 0);
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.next(), None);
    assert!(!format!("{:?}", decoded.contexts).contains("transfer_syntax"));
    let mut copy = [0; 64];
    let count = encode_user_abort_into(
        BorrowedUserAbort {
            contexts: decoded.contexts,
            user_data: decoded.user_data,
        },
        &mut copy,
    )
    .unwrap();
    assert_eq!(&copy[..count], expected);
}
#[test]
fn limits_lengths_and_empty_contexts() {
    let contexts = [mapping(3), mapping(i64::MAX)];
    for length in [0, 127, 128, 255, 256, 65_536] {
        let payload = vec![0x5a; length];
        let mut output = vec![0xa5; length + 128];
        let abort = BorrowedUserAbort {
            contexts: BorrowedContextMappings::from_slice(&contexts),
            user_data: Some(PresentationData {
                context_identifier: 3,
                single_asn1_type: &payload,
            }),
        };
        let count = encode_user_abort_into(abort, &mut output).unwrap();
        let decoded =
            decode_user_abort_borrowed(&output[..count], DecodeLimits::default()).unwrap();
        assert_eq!(decoded.contexts, abort.contexts);
        assert_eq!(decoded.user_data.unwrap().single_asn1_type, payload);
        assert!(output[count..].iter().all(|byte| *byte == 0xa5));
        assert!(
            decode_user_abort_borrowed(
                &output[..count],
                DecodeLimits {
                    max_contexts: 1,
                    ..DecodeLimits::default()
                }
            )
            .is_err()
        );
        assert!(
            decode_user_abort_borrowed(
                &output[..count],
                DecodeLimits {
                    max_pdu_size: count - 1,
                    ..DecodeLimits::default()
                }
            )
            .is_err()
        );
    }
    for input in [&[0xa0, 0][..], &[0xa0, 2, 0xa0, 0][..]] {
        let decoded = decode_user_abort_borrowed(input, DecodeLimits::default()).unwrap();
        assert!(decoded.contexts.is_empty());
        assert_eq!(decoded.user_data, None);
    }
}
#[test]
fn late_invalid_mapping_never_publishes_or_writes_partial_data() {
    for contexts in [[mapping(3), mapping(0)], [mapping(3), mapping(3)]] {
        let mut output = [0xa5; 64];
        assert!(encode_user_abort_into(abort(&contexts), &mut output).is_err());
        assert_eq!(output, [0xa5; 64]);
    }
    let cases: &[&[u8]] = &[
        &[0xa0, 0, 0],                // trailing root bytes
        &[0xa0, 2, 0x80, 0],          // unknown field
        &[0xa0, 4, 0xa0, 0, 0xa0, 0], // repeated context list
        &[0xa0, 11, 0xa0, 9, 0x30, 7, 2, 1, 0, 6, 2, 0x51, 1],
        &[0xa0, 12, 0xa0, 10, 0x30, 8, 2, 1, 3, 6, 3, 0x80, 0x51, 1],
        &[
            0xa0, 20, 0xa0, 18, 0x30, 7, 2, 1, 3, 6, 2, 0x51, 1, 0x30, 7, 2, 1, 3, 6, 2, 0x51, 1,
        ],
        &[
            0xa0, 18, 0xa0, 16, 0x30, 7, 2, 1, 3, 6, 2, 0x51, 1, 0x30, 5, 2, 1, 5, 6, 0,
        ], // malformed late OID
        &[0xa0, 13, 0xa0, 11, 0x30, 9, 2, 1, 3, 6, 2, 0x51, 1, 5, 0],
        &[
            0xa0, 22, 0x61, 9, 0x30, 7, 2, 1, 3, 0xa0, 2, 0x64, 0, 0x61, 9, 0x30, 7, 2, 1, 3, 0xa0,
            2, 0x64, 0,
        ],
    ];
    for input in cases {
        assert!(
            decode_user_abort_borrowed(input, DecodeLimits::default()).is_err(),
            "{input:?}"
        );
    }
}
#[cfg(feature = "alloc")]
#[test]
fn owned_append_and_decode_share_the_wire_profile() {
    let contexts = [mapping(3), mapping(5)];
    let borrowed = abort(&contexts);
    let owned_contexts: Vec<_> = contexts
        .iter()
        .map(|context| ContextIdentifierMapping {
            context_identifier: context.context_identifier,
            transfer_syntax: context.transfer_syntax.to_owned(),
        })
        .collect();
    let mut output = [0; 128];
    let count = encode_user_abort_into(borrowed, &mut output).unwrap();
    let mut owned = vec![0xa5];
    encode_user_abort(
        UserAbort {
            contexts: &owned_contexts,
            user_data: borrowed.user_data,
        },
        &mut owned,
    )
    .unwrap();
    assert_eq!(owned[0], 0xa5);
    assert_eq!(&owned[1..], &output[..count]);
    let decoded = decode_user_abort(&owned[1..]).unwrap();
    assert_eq!(decoded.contexts, owned_contexts);
    assert_eq!(decoded.user_data, borrowed.user_data);
}
