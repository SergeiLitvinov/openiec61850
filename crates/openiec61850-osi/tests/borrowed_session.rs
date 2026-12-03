//! Original Session framing/segmentation regressions; independent acceptance remains open.
use openiec61850_osi::*;

#[test]
fn parameter_and_spdu_length_boundaries_are_canonical_and_atomic() {
    let value = vec![0x5a; 65536];
    for length in [0, 1, 254, 255, 256, 65535] {
        let header = if length < 255 { 2 } else { 4 };
        let required = header + length;
        let mut output = vec![0xa5; required + 1];
        assert_eq!(
            encode_parameter_unit_into(17, &value[..length], &mut output[..required - 1]),
            Err(SessionSliceEncodeError::BufferTooSmall { required })
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            encode_parameter_unit_into(17, &value[..length], &mut output),
            Ok(required)
        );
        let (unit, trailing) = decode_parameter_unit(&output[..required]).unwrap();
        assert_eq!(unit.code, 17);
        assert_eq!(unit.value, &value[..length]);
        assert_eq!(trailing, []);
        assert_eq!(output[required], 0xa5);
        let mut spdu = vec![0xa5; required + 4];
        assert_eq!(
            encode_spdu_into(
                SpduKind::Other(250),
                &value[..length],
                &[1, 2, 3],
                &mut spdu[..required + 2]
            ),
            Err(SessionSliceEncodeError::BufferTooSmall {
                required: required + 3
            })
        );
        assert!(spdu.iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            encode_spdu_into(
                SpduKind::Other(250),
                &value[..length],
                &[1, 2, 3],
                &mut spdu
            ),
            Ok(required + 3)
        );
        let decoded = decode_spdu(&spdu[..required + 3]).unwrap();
        assert_eq!(decoded.kind, SpduKind::Other(250));
        assert_eq!(decoded.parameters, &value[..length]);
        assert_eq!(decoded.user_information, [1, 2, 3]);
        assert_eq!(spdu[required + 3], 0xa5);
        if length < 255 {
            assert_eq!(output[1], u8::try_from(length).unwrap());
        } else {
            assert_eq!(output[1], 255);
            assert_eq!(&output[2..4], &u16::try_from(length).unwrap().to_be_bytes());
        }
    }
    let mut output = [0xa5; 16];
    assert_eq!(
        encode_parameter_unit_into(1, &value, &mut output),
        Err(SessionSliceEncodeError::Invalid(
            SessionEncodeError::ParametersTooLarge(65536)
        ))
    );
    assert_eq!(
        encode_spdu_into(SpduKind::Connect, &value, &[], &mut output),
        Err(SessionSliceEncodeError::Invalid(
            SessionEncodeError::ParametersTooLarge(65536)
        ))
    );
    assert_eq!(output, [0xa5; 16]);
}
#[test]
fn borrowed_ssdu_segments_round_trip_without_copying_source_slices() {
    let input = [1, 2, 3, 4, 5, 6, 7];
    let mut plan = SegmentedSsdu::new(&input, 3).unwrap();
    assert_eq!(plan.len(), 3);
    let mut storage = [0xa5; 8];
    let pointer = storage.as_ptr();
    let mut reassembler = BorrowedSessionReassembler::new(7, &mut storage).unwrap();
    let expected = [
        Enclosure {
            beginning: true,
            end: false,
        },
        Enclosure {
            beginning: false,
            end: false,
        },
        Enclosure {
            beginning: false,
            end: true,
        },
    ];
    for (index, expected) in expected.into_iter().enumerate() {
        let segment = plan.next().unwrap();
        assert_eq!(segment.enclosure, Some(expected));
        assert_eq!(
            segment.user_information.as_ptr(),
            input[index * 3..].as_ptr()
        );
        assert_eq!(plan.len(), 2 - index);
        let mut output = [0xa5; 16];
        let n = encode_session_data_into(segment.enclosure, segment.user_information, &mut output)
            .unwrap();
        assert_eq!(
            &output[..5],
            &[
                1,
                3,
                25,
                1,
                if index == 0 {
                    1
                } else if index == 2 {
                    2
                } else {
                    0
                }
            ]
        );
        let spdu = decode_spdu(&output[..n]).unwrap();
        let segment = decode_session_data(&spdu).unwrap();
        if index == 2 {
            let result = reassembler.accept(segment).unwrap().unwrap();
            assert_eq!(result, &input);
            assert_eq!(result.as_ptr(), pointer);
        } else {
            assert_eq!(reassembler.accept(segment).unwrap(), None);
            assert!(reassembler.is_receiving());
        }
        assert_eq!(output[n], 0xa5);
    }
    assert_eq!(plan.next(), None);
    assert_eq!(plan.next(), None);
    assert!(!reassembler.is_receiving());
    assert_eq!(
        reassembler
            .accept(SessionDataSpdu {
                enclosure: None,
                user_information: &[9]
            })
            .unwrap(),
        Some(&[9][..])
    );
    let storage = reassembler.into_buffer();
    assert_eq!(storage[7], 0xa5);
    let next = BorrowedSessionReassembler::new(7, storage).unwrap();
    assert!(!next.is_receiving());
}
#[test]
fn rejected_segments_preserve_incomplete_prefix_and_completed_storage() {
    let mut storage = [0xa5; 4];
    let mut state = BorrowedSessionReassembler::new(4, &mut storage).unwrap();
    let make = |beginning, end, user_information| SessionDataSpdu {
        enclosure: Some(Enclosure { beginning, end }),
        user_information,
    };
    assert_eq!(state.accept(make(true, false, &[1, 2])).unwrap(), None);
    assert_eq!(
        state.accept(make(false, false, &[])),
        Err(SessionDataError::EmptyNonFinalSegment)
    );
    assert!(matches!(
        state.accept(make(true, true, &[9])),
        Err(SessionDataError::UnexpectedSegment(_))
    ));
    assert_eq!(
        state.accept(make(false, true, &[3, 4, 5])),
        Err(SessionDataError::SsduTooLarge {
            maximum: 4,
            actual: 5
        })
    );
    assert!(state.is_receiving());
    assert_eq!(
        state.accept(make(false, true, &[3, 4])).unwrap(),
        Some(&[1, 2, 3, 4][..])
    );
    assert!(!state.is_receiving());
    assert!(matches!(
        state.accept(make(false, true, &[9])),
        Err(SessionDataError::UnexpectedSegment(_))
    ));
    let bytes = state.into_buffer();
    assert_eq!(bytes, &[1, 2, 3, 4]);
    let mut state = BorrowedSessionReassembler::new(4, bytes).unwrap();
    assert_eq!(state.accept(make(true, false, &[9])).unwrap(), None);
    state.reset();
    assert!(!state.is_receiving());
    assert_eq!(
        state.accept(make(true, true, &[7])).unwrap(),
        Some(&[7][..])
    );
}
#[test]
fn zero_empty_and_exact_limits_preserve_policy_and_debug_metadata() {
    assert!(matches!(
        SegmentedSsdu::new(&[1], 0),
        Err(SessionDataError::ZeroSegmentPayload)
    ));
    let mut plan = SegmentedSsdu::new(&[], 0).unwrap();
    assert_eq!(plan.len(), 1);
    assert_eq!(
        plan.next(),
        Some(SessionDataSpdu {
            enclosure: Some(Enclosure::COMPLETE),
            user_information: &[]
        })
    );
    assert_eq!(plan.len(), 0);
    assert_eq!(plan.next(), None);
    let mut state = BorrowedSessionReassembler::new(0, &mut []).unwrap();
    assert_eq!(
        state
            .accept(SessionDataSpdu {
                enclosure: None,
                user_information: &[]
            })
            .unwrap(),
        Some(&[][..])
    );
    assert_eq!(
        state.accept(SessionDataSpdu {
            enclosure: None,
            user_information: &[1]
        }),
        Err(SessionDataError::SsduTooLarge {
            maximum: 0,
            actual: 1
        })
    );
    let mut storage = [0xa5; 2];
    assert!(matches!(
        BorrowedSessionReassembler::new(3, &mut storage),
        Err(SessionDataError::StorageTooSmall {
            available: 2,
            required: 3
        })
    ));
    assert_eq!(storage, [0xa5; 2]);
    let mut output = [0xa5; 8];
    assert_eq!(
        encode_session_data_into(None, &[7, 8], &mut output[..3]),
        Err(SessionSliceEncodeError::BufferTooSmall { required: 4 })
    );
    assert_eq!(output, [0xa5; 8]);
    assert_eq!(encode_session_data_into(None, &[7, 8], &mut output), Ok(4));
    assert_eq!(&output[..4], &[1, 0, 7, 8]);
    let summary = format!("{:?}", SegmentedSsdu::new(&[222; 4], 3).unwrap());
    assert!(!summary.contains("222"));
    assert!(!summary.contains('['));
}
#[cfg(feature = "alloc")]
#[test]
fn owned_encoders_and_reassembly_match_borrowed_profiles() {
    let input = [0x5a; 256];
    let mut segments = Vec::new();
    encode_segmented_ssdu(&input, 127, &mut segments).unwrap();
    let mut owned = SessionReassembler::new(256);
    let mut storage = [0; 256];
    let mut borrowed = BorrowedSessionReassembler::new(256, &mut storage).unwrap();
    for (segment, encoded) in SegmentedSsdu::new(&input, 127).unwrap().zip(segments) {
        let mut output = [0xa5; 260];
        let n = encode_session_data_into(segment.enclosure, segment.user_information, &mut output)
            .unwrap();
        assert_eq!(&output[..n], encoded.as_slice());
        let spdu = decode_spdu(&encoded).unwrap();
        let data = decode_session_data(&spdu).unwrap();
        let a = owned.accept(data).unwrap();
        let b = borrowed.accept(data).unwrap();
        assert_eq!(a.as_deref(), b);
    }
    for length in [0, 254, 255, 256] {
        let mut a = vec![0xa5];
        encode_parameter_unit(19, &input[..length], &mut a).unwrap();
        let mut b = [0xa5; 260];
        let n = encode_parameter_unit_into(19, &input[..length], &mut b).unwrap();
        assert_eq!(&a[1..], &b[..n]);
        assert_eq!(a[0], 0xa5);
    }
}
