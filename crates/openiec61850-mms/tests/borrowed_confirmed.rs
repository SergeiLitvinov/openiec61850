//! Core confirmed codecs, fixed-slot correlation and owned interoperability regressions.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::confirmed::*;

fn pdu(contents: &[u8], tag_number: u32) -> ConfirmedPdu<'_> {
    ConfirmedPdu {
        invoke_id: u32::MAX,
        service: ConfirmedService {
            tag_number,
            constructed: true,
            contents,
        },
    }
}
#[test]
fn confirmed_wire_lengths_all_short_capacity_and_input_identity() {
    let mut output = [0xa5; 32];
    let n = encode_identify_request_into(1, &mut output).unwrap();
    assert_eq!(&output[..n], [0xa0, 5, 2, 1, 1, 0x82, 0]);
    assert_eq!(decode_identify_request(&output[..n]), Ok(1));
    for tag in [0, 30, 31, 127, 128, u32::MAX] {
        for length in [0, 1, 127, 128, 255, 256, 1024] {
            let contents = vec![0xfe; length];
            let value = pdu(&contents, tag);
            let mut encoded = vec![0xa5; length + 32];
            let n = encode_confirmed_request_into(value, &mut encoded).unwrap();
            let decoded = decode_confirmed_request(&encoded[..n]).unwrap();
            assert_eq!(decoded, value);
            let start = encoded.as_ptr() as usize;
            let ptr = decoded.service.contents.as_ptr() as usize;
            assert!(ptr >= start && ptr + length <= start + n);
            assert!(encoded[n..].iter().all(|b| *b == 0xa5));
            for capacity in 0..n {
                let mut short = vec![0xa5; n + 4];
                let expected = Err(SliceEncodeError::BufferTooSmall { required: n });
                assert_eq!(
                    encode_confirmed_request_into(value, &mut short[..capacity]),
                    expected
                );
                assert_eq!(
                    encode_confirmed_response_into(value, &mut short[..capacity]),
                    expected
                );
                assert!(short.iter().all(|b| *b == 0xa5));
            }
            #[cfg(feature = "alloc")]
            {
                let mut owned = vec![42];
                encode_confirmed_request(value, &mut owned);
                assert_eq!(&owned[1..], &encoded[..n]);
            }
            encode_confirmed_response_into(value, &mut encoded).unwrap();
            assert_eq!(decode_confirmed_response(&encoded[..n]).unwrap(), value);
            #[cfg(feature = "alloc")]
            {
                let mut owned = vec![42];
                encode_confirmed_response(value, &mut owned);
                assert_eq!(&owned[1..], &encoded[..n]);
            }
        }
    }
}
#[test]
fn identify_validation_atomicity_and_owned_append() {
    let response = IdentifyResponse {
        vendor_name: b"a",
        model_name: b"b",
        revision: b"c",
    };
    let mut output = [0xa5; 64];
    let n = encode_identify_response_into(1, response, &mut output).unwrap();
    assert_eq!(
        &output[..n],
        [
            0xa1, 14, 2, 1, 1, 0xa2, 9, 0x80, 1, b'a', 0x81, 1, b'b', 0x82, 1, b'c'
        ]
    );
    assert_eq!(decode_identify_response(&output[..n]), Ok((1, response)));
    for capacity in 0..n {
        let mut short = [0xa5; 64];
        assert_eq!(
            encode_identify_response_into(1, response, &mut short[..capacity]),
            Err(ConfirmedSliceError::Output(
                SliceEncodeError::BufferTooSmall { required: n }
            ))
        );
        assert_eq!(short, [0xa5; 64]);
    }
    for index in 0..3 {
        let mut invalid = response;
        match index {
            0 => invalid.vendor_name = b"\x1f",
            1 => invalid.model_name = b"\x7f",
            _ => invalid.revision = b"\xff",
        }
        for capacity in [0, 64] {
            let mut bytes = [0xa5; 64];
            assert_eq!(
                encode_identify_response_into(1, invalid, &mut bytes[..capacity]),
                Err(ConfirmedSliceError::Invalid(
                    ConfirmedError::InvalidVisibleString
                ))
            );
            assert_eq!(bytes, [0xa5; 64]);
        }
        #[cfg(feature = "alloc")]
        {
            let mut owned = vec![42];
            assert_eq!(
                encode_identify_response(1, invalid, &mut owned),
                Err(ConfirmedError::InvalidVisibleString)
            );
            assert_eq!(owned, [42]);
        }
    }
    #[cfg(feature = "alloc")]
    {
        let mut owned = vec![42];
        encode_identify_response(1, response, &mut owned).unwrap();
        assert_eq!(&owned[1..], &output[..n]);
    }
}
#[test]
fn decoder_strict_fields_and_explicit_quotas() {
    let mut output = [0; 64];
    let n = encode_confirmed_request_into(pdu(&[1, 2, 3], 4), &mut output).unwrap();
    let mut limits = ConfirmedDecodeLimits {
        max_pdu_size: n,
        max_service_size: 3,
        max_identify_string: 1,
    };
    assert!(decode_confirmed_request_with_limits(&output[..n], limits).is_ok());
    limits.max_service_size = 2;
    assert_eq!(
        decode_confirmed_request_with_limits(&output[..n], limits),
        Err(ConfirmedError::ResourceLimitExceeded {
            resource: "service size",
            limit: 2
        })
    );
    limits.max_pdu_size = n - 1;
    assert_eq!(
        decode_confirmed_request_with_limits(&output[..n], limits),
        Err(ConfirmedError::ResourceLimitExceeded {
            resource: "PDU size",
            limit: n - 1
        })
    );
    assert!(decode_confirmed_request(&output[..=n]).is_err());
    assert!(decode_confirmed_response(&output[..n]).is_err());
    assert_eq!(
        decode_confirmed_request(&[0xa0, 5, 2, 1, 0xff, 0x82, 0]),
        Err(ConfirmedError::InvalidInvokeId(-1))
    );
    assert_eq!(
        decode_confirmed_request(&[0xa0, 5, 2, 1, 1, 5, 0]),
        Err(ConfirmedError::InvalidServiceTag)
    );
    assert!(decode_identify_request(&[0xa0, 6, 2, 1, 1, 0x82, 1, 0]).is_err());
    let response = IdentifyResponse {
        vendor_name: b"ab",
        model_name: b"",
        revision: b"",
    };
    let n = encode_identify_response_into(0, response, &mut output).unwrap();
    limits.max_pdu_size = n;
    limits.max_service_size = 64;
    assert_eq!(
        decode_identify_response_with_limits(&output[..n], limits),
        Err(ConfirmedError::ResourceLimitExceeded {
            resource: "Identify string",
            limit: 1
        })
    );
    limits.max_identify_string = 2;
    let (_, decoded) = decode_identify_response_with_limits(&output[..n], limits).unwrap();
    assert_eq!(decoded, response);
    assert_eq!(decoded.vendor_name.as_ptr(), output[9..].as_ptr());
}
#[test]
fn tracker_storage_zero_capacity_and_reclamation() {
    let mut slots = [ConfirmedSlot::EMPTY; 3];
    let ptr = slots.as_ptr();
    assert!(matches!(
        BorrowedConfirmedTracker::new(4, &mut slots),
        Err(ConfirmedError::StorageTooSmall { required: 4 })
    ));
    assert_eq!(slots, [ConfirmedSlot::EMPTY; 3]);
    let mut empty = BorrowedConfirmedTracker::new(0, &mut slots).unwrap();
    assert_eq!(empty.register(0), Err(ConfirmedError::OutstandingLimit(0)));
    assert_eq!(empty.complete(0), Err(ConfirmedError::UnknownInvokeId(0)));
    assert_eq!(empty.expire_into(u64::MAX, &mut []), Ok(0));
    let storage = empty.into_storage();
    assert_eq!(storage.as_ptr(), ptr);
    assert_eq!(storage, [ConfirmedSlot::EMPTY; 3]);
    let mut tracker = BorrowedConfirmedTracker::new(2, storage).unwrap();
    tracker.register(0).unwrap();
    tracker.register(u32::MAX).unwrap();
    assert_eq!(
        tracker.register(0),
        Err(ConfirmedError::DuplicateInvokeId(0))
    );
    assert_eq!(
        tracker.register(1),
        Err(ConfirmedError::OutstandingLimit(2))
    );
    assert_eq!(tracker.cancel(1), Err(ConfirmedError::UnknownInvokeId(1)));
    assert_eq!(tracker.pending_count(), 2);
    tracker.complete(0).unwrap();
    tracker.cancel(u32::MAX).unwrap();
    assert_eq!(tracker.into_storage()[2], ConfirmedSlot::EMPTY);
}
#[test]
fn tracker_deadlines_and_expiry_output_rollback() {
    let mut slots = [ConfirmedSlot::EMPTY; 5];
    let mut tracker = BorrowedConfirmedTracker::new(5, &mut slots).unwrap();
    tracker.register_with_deadline(30, 100).unwrap();
    tracker.register_with_deadline(10, 0).unwrap();
    tracker.register(0).unwrap();
    tracker.register_with_deadline(u32::MAX, u64::MAX).unwrap();
    tracker.register_with_deadline(20, 99).unwrap();
    let mut output = [42; 4];
    assert_eq!(
        tracker.expire_into(100, &mut output[..2]),
        Err(ConfirmedError::StorageTooSmall { required: 3 })
    );
    assert_eq!(tracker.pending_count(), 5);
    assert_eq!(output, [42; 4]);
    assert_eq!(tracker.expire_into(100, &mut output), Ok(3));
    assert_eq!(output, [10, 20, 30, 42]);
    assert_eq!(
        tracker.complete_at(u32::MAX, u64::MAX),
        Err(ConfirmedError::DeadlineElapsed(u32::MAX))
    );
    assert_eq!(
        tracker.complete_at(u32::MAX, u64::MAX),
        Err(ConfirmedError::UnknownInvokeId(u32::MAX))
    );
    assert_eq!(tracker.expire_into(u64::MAX, &mut []), Ok(0));
    tracker.complete_at(0, u64::MAX).unwrap();
    tracker.register_with_deadline(7, 11).unwrap();
    tracker.complete_at(7, 10).unwrap();
    assert_eq!(tracker.pending_count(), 0);
}
#[cfg(feature = "alloc")]
#[test]
fn fixed_slots_match_owned_tracker_over_mixed_operations() {
    let mut slots = [ConfirmedSlot::EMPTY; 7];
    let mut core = BorrowedConfirmedTracker::new(7, &mut slots).unwrap();
    let mut owned = ConfirmedTracker::new(7);
    let mut seed = 5u32;
    for now in 0..3000 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let id = seed % 13;
        match (seed >> 16) % 6 {
            0 => assert_eq!(core.register(id), owned.register(id)),
            1 => assert_eq!(
                core.register_with_deadline(id, now + 3),
                owned.register_with_deadline(id, now + 3)
            ),
            2 => assert_eq!(core.complete(id), owned.complete(id)),
            3 => assert_eq!(core.complete_at(id, now), owned.complete_at(id, now)),
            4 => assert_eq!(core.cancel(id), owned.cancel(id)),
            _ => {
                let mut output = [42; 7];
                let count = core.expire_into(now, &mut output).unwrap();
                assert_eq!(&output[..count], owned.expire(now));
                assert!(output[count..].iter().all(|id| *id == 42));
            }
        }
        assert_eq!(core.pending_count(), owned.pending_count());
    }
    for id in 0..13 {
        assert_eq!(core.complete(id), owned.complete(id));
    }
}
