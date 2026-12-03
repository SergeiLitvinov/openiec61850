//! Caller-slot MMS client lifecycle, rollback and owned state interoperability.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::association::*;
use openiec61850_mms::confirmed::{ConfirmedError, ConfirmedSlot};
use openiec61850_mms::*;
fn request() -> InitiateRequest<'static> {
    let bits = BitString {
        unused_bits: 0,
        bytes: &[0x80],
    };
    InitiateRequest {
        local_detail_calling: None,
        proposed_max_outstanding_calling: 2,
        proposed_max_outstanding_called: 2,
        proposed_nesting_level: Some(8),
        proposed_version: 1,
        proposed_parameter_cbb: bits,
        services_supported_calling: bits,
    }
}
fn response(limit: u16) -> Vec<u8> {
    let bits = BitString {
        unused_bits: 0,
        bytes: &[0x80],
    };
    let response = InitiateResponse {
        local_detail_called: None,
        negotiated_max_outstanding_calling: limit,
        negotiated_max_outstanding_called: 2,
        negotiated_nesting_level: Some(8),
        negotiated_version: 1,
        negotiated_parameter_cbb: bits,
        services_supported_called: bits,
    };
    let mut output = vec![0; 128];
    let n = encode_initiate_response_into(response, &mut output).unwrap();
    output.truncate(n);
    output
}
fn invalid(expected: AssociationState, actual: AssociationState) -> AssociationError {
    AssociationError::InvalidState { expected, actual }
}
#[test]
fn peer_receive_detail_survives_response_storage_and_conclude_refusal_only() {
    for detail in [None, Some(0), Some(32), Some(u32::MAX)] {
        let mut slots = [ConfirmedSlot::EMPTY; 2];
        let mut client = BorrowedClientAssociation::new(&mut slots);
        assert_eq!(client.peer_receive_pdu_limit(), None);
        client.begin(request(), 100, &mut [0; 128]).unwrap();
        let mut encoded = response(2);
        let decoded = decode_initiate_response(&encoded).unwrap();
        let modified = InitiateResponse {
            local_detail_called: detail,
            ..decoded
        };
        let mut replacement = [0; 128];
        let used = encode_initiate_response_into(modified, &mut replacement).unwrap();
        encoded.clear();
        client.accept_response(&replacement[..used], 1).unwrap();
        replacement.fill(0);
        assert_eq!(client.peer_receive_pdu_limit(), detail);
        client.begin_conclude().unwrap();
        client.resume_after_conclude().unwrap();
        assert_eq!(client.peer_receive_pdu_limit(), detail);
        client.begin_conclude().unwrap();
        client.finish_conclude().unwrap();
        assert_eq!(client.peer_receive_pdu_limit(), None);
    }
}
fn service_guards(association: &mut BorrowedClientAssociation<'_>) {
    let error = invalid(AssociationState::Associated, association.state());
    assert_eq!(association.register_confirmed(1, 100), Err(error.clone()));
    assert_eq!(association.complete_confirmed(1), Err(error.clone()));
    assert_eq!(
        association.complete_confirmed_at(1, 100),
        Err(error.clone())
    );
    assert_eq!(association.cancel_confirmed(1), Err(error.clone()));
    let mut output = [42; 3];
    assert_eq!(
        association.expire_confirmed_into(100, &mut output),
        Err(error)
    );
    assert_eq!(output, [42; 3]);
}
#[test]
fn lifecycle_guards_conclude_refusal_and_success() {
    let mut slots = [ConfirmedSlot::EMPTY; 2];
    let mut association = BorrowedClientAssociation::new(&mut slots);
    service_guards(&mut association);
    assert_eq!(
        association.accept_response(&[], 0),
        Err(invalid(
            AssociationState::AwaitingInitiateResponse,
            AssociationState::Idle
        ))
    );
    assert_eq!(
        association.begin_conclude(),
        Err(invalid(
            AssociationState::Associated,
            AssociationState::Idle
        ))
    );
    assert_eq!(
        association.resume_after_conclude(),
        Err(invalid(
            AssociationState::Concluding,
            AssociationState::Idle
        ))
    );
    let mut output = [0xa5; 64];
    association.begin(request(), 100, &mut output).unwrap();
    service_guards(&mut association);
    let before = output;
    assert_eq!(
        association.begin(request(), 100, &mut output),
        Err(invalid(
            AssociationState::Idle,
            AssociationState::AwaitingInitiateResponse
        ))
    );
    assert_eq!(output, before);
    association.accept_response(&response(2), 99).unwrap();
    assert_eq!(
        association.accept_response(&[], 0),
        Err(invalid(
            AssociationState::AwaitingInitiateResponse,
            AssociationState::Associated
        ))
    );
    association.register_confirmed(1, 200).unwrap();
    assert_eq!(
        association.begin_conclude(),
        Err(AssociationError::OutstandingRequests(1))
    );
    assert_eq!(association.state(), AssociationState::Associated);
    assert_eq!(association.pending_count(), 1);
    association.cancel_confirmed(1).unwrap();
    association.begin_conclude().unwrap();
    service_guards(&mut association);
    assert_eq!(
        association.begin(request(), 100, &mut output),
        Err(invalid(
            AssociationState::Idle,
            AssociationState::Concluding
        ))
    );
    assert_eq!(output, before);
    assert_eq!(
        association.accept_response(&[], 0),
        Err(invalid(
            AssociationState::AwaitingInitiateResponse,
            AssociationState::Concluding
        ))
    );
    assert_eq!(
        association.begin_conclude(),
        Err(invalid(
            AssociationState::Associated,
            AssociationState::Concluding
        ))
    );
    association.resume_after_conclude().unwrap();
    association.register_confirmed(2, 200).unwrap();
    association.complete_confirmed(2).unwrap();
    assert_eq!(
        association.finish_conclude(),
        Err(invalid(
            AssociationState::Concluding,
            AssociationState::Associated
        ))
    );
    association.begin_conclude().unwrap();
    association.finish_conclude().unwrap();
    assert_eq!(association.state(), AssociationState::Idle);
    service_guards(&mut association);
}
#[test]
fn begin_preflight_preserves_state_output_and_slot_storage() {
    let mut probe = [0; 64];
    let required = encode_initiate_request_into(request(), &mut probe).unwrap();
    for capacity in 0..required {
        let mut slots = [ConfirmedSlot::EMPTY; 2];
        let mut association = BorrowedClientAssociation::new(&mut slots);
        let mut output = [0xa5; 64];
        assert_eq!(
            association.begin(request(), 100, &mut output[..capacity]),
            Err(AssociationError::Mms(MmsError::BerSlice(
                SliceEncodeError::BufferTooSmall { required }
            )))
        );
        assert_eq!(output, [0xa5; 64]);
        assert_eq!(association.state(), AssociationState::Idle);
        assert_eq!(association.into_storage(), [ConfirmedSlot::EMPTY; 2]);
    }
    let mut slots = [ConfirmedSlot::EMPTY; 2];
    let mut association = BorrowedClientAssociation::new(&mut slots);
    let mut invalid = request();
    invalid.services_supported_calling = BitString {
        unused_bits: 3,
        bytes: &[1],
    };
    let mut output = [0xa5; 64];
    assert_eq!(
        association.begin(invalid, 100, &mut output),
        Err(AssociationError::Mms(MmsError::InvalidBitString))
    );
    assert_eq!(output, [0xa5; 64]);
    assert_eq!(association.state(), AssociationState::Idle);
    let n = association.begin(request(), 100, &mut output).unwrap();
    assert_eq!(decode_initiate_request(&output[..n]), Ok(request()));
    assert!(output[n..].iter().all(|b| *b == 0xa5));
    assert_eq!(association.into_storage(), [ConfirmedSlot::EMPTY; 2]);
}
#[test]
fn response_capacity_decode_and_deadline_failure_priority() {
    let mut slots = [ConfirmedSlot::EMPTY; 1];
    let mut association = BorrowedClientAssociation::new(&mut slots);
    association.begin(request(), 100, &mut [0; 64]).unwrap();
    assert!(matches!(
        association.accept_response(&[0xa9, 0], 1),
        Err(AssociationError::Mms(_))
    ));
    assert_eq!(
        association.state(),
        AssociationState::AwaitingInitiateResponse
    );
    assert_eq!(
        association.accept_response(&response(2), 99),
        Err(AssociationError::Confirmed(
            ConfirmedError::StorageTooSmall { required: 2 }
        ))
    );
    assert_eq!(
        association.state(),
        AssociationState::AwaitingInitiateResponse
    );
    let negotiated = association
        .accept_response(&response(1), 99)
        .unwrap()
        .negotiated_max_outstanding_calling;
    assert_eq!(negotiated, 1);
    association.cancel();
    association.begin(request(), 100, &mut [0; 64]).unwrap();
    assert_eq!(
        association.accept_response(&response(2), 100),
        Err(AssociationError::InitiateDeadlineElapsed)
    );
    assert_eq!(association.state(), AssociationState::Idle);
    association.begin(request(), 100, &mut [0; 64]).unwrap();
    assert_eq!(
        association.accept_response(&[], 100),
        Err(AssociationError::InitiateDeadlineElapsed)
    );
    assert_eq!(association.state(), AssociationState::Idle);
    assert_eq!(association.pending_count(), 0);
    assert_eq!(association.into_storage(), [ConfirmedSlot::EMPTY; 1]);
}
#[test]
fn explicit_response_quotas_and_zero_negotiated_limit() {
    for limits in [
        DecodeLimits {
            max_pdu_size: 0,
            ..DecodeLimits::default()
        },
        DecodeLimits {
            max_capability_octets: 0,
            ..DecodeLimits::default()
        },
    ] {
        let mut slots = [ConfirmedSlot::EMPTY; 2];
        let mut association = BorrowedClientAssociation::with_limits(&mut slots, limits);
        association.begin(request(), 100, &mut [0; 64]).unwrap();
        assert!(matches!(
            association.accept_response(&response(2), 99),
            Err(AssociationError::Mms(
                MmsError::ResourceLimitExceeded { .. }
            ))
        ));
        assert_eq!(
            association.state(),
            AssociationState::AwaitingInitiateResponse
        );
        assert_eq!(
            association.accept_response(&response(2), 100),
            Err(AssociationError::InitiateDeadlineElapsed)
        );
        assert_eq!(association.into_storage(), [ConfirmedSlot::EMPTY; 2]);
    }
    let mut association = BorrowedClientAssociation::new(&mut []);
    association.begin(request(), 100, &mut [0; 64]).unwrap();
    assert_eq!(
        association
            .accept_response(&response(0), 99)
            .unwrap()
            .negotiated_max_outstanding_calling,
        0
    );
    assert_eq!(association.state(), AssociationState::Associated);
    assert_eq!(
        association.register_confirmed(0, 100),
        Err(AssociationError::Confirmed(
            ConfirmedError::OutstandingLimit(0)
        ))
    );
    association.begin_conclude().unwrap();
    association.resume_after_conclude().unwrap();
    assert_eq!(
        association.register_confirmed(0, 100),
        Err(AssociationError::Confirmed(
            ConfirmedError::OutstandingLimit(0)
        ))
    );
}
#[test]
fn lifetime_independence_reclamation_cancel_and_expiry_atomicity() {
    let mut slots = [ConfirmedSlot::EMPTY; 3];
    let ptr = slots.as_ptr();
    let mut association = BorrowedClientAssociation::new(&mut slots);
    {
        let bits = [0x80];
        let mut req = request();
        req.services_supported_calling = BitString {
            unused_bits: 0,
            bytes: &bits,
        };
        association.begin(req, 100, &mut [0; 64]).unwrap();
    }
    let mut wire = response(3);
    let start = wire.as_ptr() as usize;
    let decoded = association.accept_response(&wire, 99).unwrap();
    let ptr_bits = decoded.services_supported_called.bytes.as_ptr() as usize;
    assert!(ptr_bits >= start && ptr_bits < start + wire.len());
    wire.fill(0);
    association.register_confirmed(30, 100).unwrap();
    association.register_confirmed(10, 100).unwrap();
    association.register_confirmed(20, 101).unwrap();
    let mut output = [42; 3];
    assert_eq!(
        association.expire_confirmed_into(100, &mut output[..1]),
        Err(AssociationError::Confirmed(
            ConfirmedError::StorageTooSmall { required: 2 }
        ))
    );
    assert_eq!(association.pending_count(), 3);
    assert_eq!(output, [42; 3]);
    assert_eq!(association.expire_confirmed_into(100, &mut output), Ok(2));
    assert_eq!(output, [10, 30, 42]);
    assert_eq!(
        association.complete_confirmed_at(20, 101),
        Err(AssociationError::Confirmed(
            ConfirmedError::DeadlineElapsed(20)
        ))
    );
    assert_eq!(association.pending_count(), 0);
    association.register_confirmed(1, 200).unwrap();
    association.cancel();
    assert_eq!(association.state(), AssociationState::Idle);
    assert_eq!(association.pending_count(), 0);
    association.begin(request(), 200, &mut [0; 64]).unwrap();
    association.accept_response(&response(1), 199).unwrap();
    assert_eq!(
        association.complete_confirmed(1),
        Err(AssociationError::Confirmed(
            ConfirmedError::UnknownInvokeId(1)
        ))
    );
    association.register_confirmed(1, 200).unwrap();
    association.cancel_confirmed(1).unwrap();
    let storage = association.into_storage();
    assert_eq!(storage.as_ptr(), ptr);
    let before = storage.to_vec();
    let idle = BorrowedClientAssociation::new(storage);
    assert_eq!(idle.state(), AssociationState::Idle);
    assert_eq!(idle.into_storage(), before);
}
#[cfg(feature = "alloc")]
#[test]
fn core_and_owned_associations_match_negotiation_and_request_lifecycle() {
    for limit in [0, 1, 7] {
        let mut slots = [ConfirmedSlot::EMPTY; 7];
        let mut core = BorrowedClientAssociation::new(&mut slots);
        let mut owned = ClientAssociation::new();
        let mut output = [0xa5; 64];
        let mut owned_output = vec![42];
        let n = core.begin(request(), 100, &mut output).unwrap();
        owned.begin(request(), 100, &mut owned_output).unwrap();
        assert_eq!(&output[..n], &owned_output[1..]);
        let wire = response(limit);
        assert_eq!(
            core.accept_response(&wire, 99),
            owned.accept_response(&wire, 99)
        );
        let mut seed = 5u32;
        for now in 100..2100 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let id = seed % 11;
            match (seed >> 16) % 5 {
                0 => assert_eq!(
                    core.register_confirmed(id, now + 2),
                    owned.register_confirmed(id, now + 2)
                ),
                1 => assert_eq!(core.complete_confirmed(id), owned.complete_confirmed(id)),
                2 => assert_eq!(
                    core.complete_confirmed_at(id, now),
                    owned.complete_confirmed_at(id, now)
                ),
                3 => assert_eq!(core.cancel_confirmed(id), owned.cancel_confirmed(id)),
                _ => {
                    let mut expired = [42; 7];
                    let n = core.expire_confirmed_into(now, &mut expired).unwrap();
                    assert_eq!(&expired[..n], owned.expire_confirmed(now).unwrap());
                }
            }
            assert_eq!(core.state(), owned.state());
        }
        core.cancel();
        owned.cancel();
        assert_eq!(core.state(), owned.state());
        assert_eq!(core.complete_confirmed(0), owned.complete_confirmed(0));
    }
}
