//! Project-authored caller-owned ACSE state, rollback and interoperability cases.
use openiec61850_acse::connection::{
    AssociationState, BorrowedAssociationError, BorrowedInitiator, BorrowedResponder,
};
use openiec61850_acse::*;
use openiec61850_ber::{ObjectIdentifierRef, SliceEncodeError};
fn oid() -> ObjectIdentifierRef<'static> {
    ObjectIdentifierRef::from_arcs(&[1, 2, 3]).unwrap()
}
fn request() -> BorrowedAssociateRequest<'static> {
    BorrowedAssociateRequest {
        application_context: oid(),
        called: None,
        calling: None,
        authentication: None,
        application_context_names: BorrowedContextNames::default(),
        implementation_information: None,
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn response(result: AssociateResult) -> BorrowedAssociateResponse<'static> {
    BorrowedAssociateResponse {
        application_context: oid(),
        result,
        diagnostic: AssociateDiagnostic::User(0),
        responding: None,
        authentication: None,
        application_context_names: BorrowedContextNames::default(),
        implementation_information: None,
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn release_request() -> BorrowedReleaseRequest<'static> {
    BorrowedReleaseRequest {
        reason: Some(ReleaseRequestReason::Normal),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn release_response(reason: ReleaseResponseReason) -> BorrowedReleaseResponse<'static> {
    BorrowedReleaseResponse {
        reason: Some(reason),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn abort() -> BorrowedAbort<'static> {
    BorrowedAbort {
        source: AbortSource::User,
        diagnostic: Some(AbortDiagnostic::ProtocolError),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn associate(initiator: &mut BorrowedInitiator<'_>, responder: &mut BorrowedResponder<'_>) {
    let mut input = [0; 64];
    let n = initiator.send_request(&request(), &mut input).unwrap();
    let decoded = responder.receive_request(&input[..n]).unwrap();
    assert_eq!(decoded.application_context, oid());
    let n = responder
        .send_response(&response(AssociateResult::Accepted), &mut input)
        .unwrap();
    initiator.receive_response(&input[..n]).unwrap();
    assert_eq!(initiator.state(), AssociationState::Associated);
    assert_eq!(responder.state(), AssociationState::Associated);
}
#[test]
fn complete_acceptance_release_refusal_retry_and_context_tail() {
    let mut init_storage = [0xa5; 8];
    let mut resp_storage = [0xa5; 8];
    let mut initiator = BorrowedInitiator::new(&mut init_storage);
    let mut responder = BorrowedResponder::new(&mut resp_storage);
    associate(&mut initiator, &mut responder);
    let mut bytes = [0; 64];
    for reason in [
        ReleaseResponseReason::NotFinished,
        ReleaseResponseReason::Normal,
    ] {
        let n = initiator
            .send_release(release_request(), &mut bytes)
            .unwrap();
        responder.receive_release(&bytes[..n]).unwrap();
        assert_eq!(initiator.state(), AssociationState::AwaitingReleaseResponse);
        assert_eq!(responder.state(), AssociationState::AwaitingReleaseResponse);
        let n = responder
            .send_release(release_response(reason), &mut bytes)
            .unwrap();
        initiator.receive_release(&bytes[..n]).unwrap();
        let expected = if reason == ReleaseResponseReason::NotFinished {
            AssociationState::Associated
        } else {
            AssociationState::Closed
        };
        assert_eq!(initiator.state(), expected);
        assert_eq!(responder.state(), expected);
    }
    assert_eq!(initiator.requested_context(), Some(oid()));
    assert_eq!(responder.requested_context(), Some(oid()));
    for storage in [initiator.into_storage(), responder.into_storage()] {
        assert_eq!(&storage[..2], &[0x2a, 3]);
        assert_eq!(&storage[2..], &[0xa5; 6]);
    }
}
#[test]
fn context_outlives_source_arcs_and_received_message_storage() {
    let mut storage = [0; 8];
    let mut source = [1, 2, 3];
    let mut bytes = [0; 64];
    let mut initiator = BorrowedInitiator::new(&mut storage);
    {
        let mut request = request();
        request.application_context = ObjectIdentifierRef::from_arcs(&source).unwrap();
        initiator.send_request(&request, &mut bytes).unwrap();
    }
    source[2] = 99;
    assert_ne!(ObjectIdentifierRef::from_arcs(&source).unwrap(), oid());
    assert_eq!(initiator.requested_context(), Some(oid()));
    let mut storage = [0; 8];
    let mut responder = BorrowedResponder::new(&mut storage);
    responder.receive_request(&bytes[..8]).unwrap();
    bytes.fill(0xff);
    assert_eq!(responder.requested_context(), Some(oid()));
    let n = responder
        .send_response(&response(AssociateResult::Accepted), &mut bytes)
        .unwrap();
    assert_eq!(
        initiator.receive_response(&bytes[..n]).unwrap().result,
        AssociateResult::Accepted
    );
}
#[test]
fn exact_context_storage_capacity_and_request_output_preflight_are_atomic() {
    for capacity in 0..2 {
        let mut storage = [0xa5; 8];
        let mut output = [0xa5; 64];
        let mut initiator = BorrowedInitiator::new(&mut storage[..capacity]);
        assert_eq!(
            initiator.send_request(&request(), &mut output),
            Err(BorrowedAssociationError::StorageTooSmall { required: 2 })
        );
        assert_eq!(initiator.state(), AssociationState::Idle);
        assert_eq!(initiator.requested_context(), None);
        assert_eq!(initiator.into_storage(), &[0xa5; 8][..capacity]);
        assert_eq!(storage, [0xa5; 8]);
        assert_eq!(output, [0xa5; 64]);
        let mut responder = BorrowedResponder::new(&mut storage[..capacity]);
        let n = encode_associate_request_into(&request(), &mut output).unwrap();
        assert_eq!(
            responder.receive_request(&output[..n]),
            Err(BorrowedAssociationError::StorageTooSmall { required: 2 })
        );
        assert_eq!(responder.state(), AssociationState::Idle);
        assert_eq!(responder.requested_context(), None);
        assert_eq!(responder.into_storage(), &[0xa5; 8][..capacity]);
        assert_eq!(storage, [0xa5; 8]);
    }
    for capacity in 0..8 {
        let mut storage = [0xa5; 8];
        let mut output = [0xa5; 64];
        let mut initiator = BorrowedInitiator::new(&mut storage);
        assert_eq!(
            initiator.send_request(&request(), &mut output[..capacity]),
            Err(BorrowedAssociationError::Encoding(AcseSliceError::Output(
                SliceEncodeError::BufferTooSmall { required: 8 }
            )))
        );
        assert_eq!(initiator.state(), AssociationState::Idle);
        assert_eq!(initiator.requested_context(), None);
        assert_eq!(initiator.into_storage(), &[0xa5; 8]);
        assert_eq!(output, [0xa5; 64]);
    }
}
#[test]
fn response_context_mismatch_even_on_rejection_preserves_state_and_output() {
    let mut is = [0xa5; 8];
    let mut rs = [0xa5; 8];
    let mut output = [0; 64];
    let mut initiator = BorrowedInitiator::new(&mut is);
    let mut responder = BorrowedResponder::new(&mut rs);
    let n = initiator.send_request(&request(), &mut output).unwrap();
    responder.receive_request(&output[..n]).unwrap();
    for result in [
        AssociateResult::Accepted,
        AssociateResult::RejectedPermanent,
        AssociateResult::RejectedTransient,
    ] {
        let mut response = response(result);
        response.application_context = ObjectIdentifierRef::from_arcs(&[1, 2, 4]).unwrap();
        output.fill(0xa5);
        assert_eq!(
            responder.send_response(&response, &mut output),
            Err(BorrowedAssociationError::ApplicationContextMismatch)
        );
        assert_eq!(output, [0xa5; 64]);
        assert_eq!(
            responder.state(),
            AssociationState::AwaitingAssociateResponse
        );
        let n = encode_associate_response_into(&response, &mut output).unwrap();
        assert_eq!(
            initiator.receive_response(&output[..n]),
            Err(BorrowedAssociationError::ApplicationContextMismatch)
        );
        assert_eq!(
            initiator.state(),
            AssociationState::AwaitingAssociateResponse
        );
    }
    output.fill(0xa5);
    assert!(matches!(
        responder.send_response(&response(AssociateResult::Accepted), &mut output[..19]),
        Err(BorrowedAssociationError::Encoding(_))
    ));
    assert_eq!(output, [0xa5; 64]);
    assert_eq!(
        responder.state(),
        AssociationState::AwaitingAssociateResponse
    );
    let n = responder
        .send_response(&response(AssociateResult::RejectedTransient), &mut output)
        .unwrap();
    initiator.receive_response(&output[..n]).unwrap();
    assert_eq!(initiator.state(), AssociationState::Closed);
    assert_eq!(responder.state(), AssociationState::Closed);
    assert_eq!(&initiator.into_storage()[..2], &[0x2a, 3]);
    assert_eq!(&responder.into_storage()[..2], &[0x2a, 3]);
}
fn prepared_initiator(storage: &mut [u8], state: AssociationState) -> BorrowedInitiator<'_> {
    let mut initiator = BorrowedInitiator::new(storage);
    let mut bytes = [0; 64];
    if state == AssociationState::Idle {
        return initiator;
    }
    initiator.send_request(&request(), &mut bytes).unwrap();
    if state == AssociationState::AwaitingAssociateResponse {
        return initiator;
    }
    if state == AssociationState::Aborted {
        initiator.send_abort(abort(), &mut bytes).unwrap();
        return initiator;
    }
    let result = if state == AssociationState::Closed {
        AssociateResult::RejectedPermanent
    } else {
        AssociateResult::Accepted
    };
    let n = encode_associate_response_into(&response(result), &mut bytes).unwrap();
    initiator.receive_response(&bytes[..n]).unwrap();
    if state == AssociationState::AwaitingReleaseResponse {
        initiator
            .send_release(release_request(), &mut bytes)
            .unwrap();
    }
    initiator
}
fn prepared_responder(storage: &mut [u8], state: AssociationState) -> BorrowedResponder<'_> {
    let mut responder = BorrowedResponder::new(storage);
    let mut bytes = [0; 64];
    if state == AssociationState::Idle {
        return responder;
    }
    let n = encode_associate_request_into(&request(), &mut bytes).unwrap();
    responder.receive_request(&bytes[..n]).unwrap();
    if state == AssociationState::AwaitingAssociateResponse {
        return responder;
    }
    if state == AssociationState::Aborted {
        responder.send_abort(abort(), &mut bytes).unwrap();
        return responder;
    }
    let result = if state == AssociationState::Closed {
        AssociateResult::RejectedPermanent
    } else {
        AssociateResult::Accepted
    };
    responder
        .send_response(&response(result), &mut bytes)
        .unwrap();
    if state == AssociationState::AwaitingReleaseResponse {
        let n = encode_release_request_into(release_request(), &mut bytes).unwrap();
        responder.receive_release(&bytes[..n]).unwrap();
    }
    responder
}
#[test]
fn all_invalid_state_operations_preserve_current_state_and_output() {
    for state in [
        AssociationState::Idle,
        AssociationState::AwaitingAssociateResponse,
        AssociationState::Associated,
        AssociationState::AwaitingReleaseResponse,
        AssociationState::Closed,
        AssociationState::Aborted,
    ] {
        let mut storage = [0; 8];
        let mut output = [0xa5; 64];
        let mut initiator = prepared_initiator(&mut storage, state);
        if state != AssociationState::Idle {
            assert!(matches!(
                initiator.send_request(&request(), &mut output),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if state != AssociationState::AwaitingAssociateResponse {
            assert!(matches!(
                initiator.receive_response(&[]),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if state != AssociationState::Associated {
            assert!(matches!(
                initiator.send_release(release_request(), &mut output),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if state != AssociationState::AwaitingReleaseResponse {
            assert!(matches!(
                initiator.receive_release(&[]),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if matches!(
            state,
            AssociationState::Idle | AssociationState::Closed | AssociationState::Aborted
        ) {
            assert!(matches!(
                initiator.send_abort(abort(), &mut output),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
            assert!(matches!(
                initiator.receive_abort(&[]),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        assert_eq!(initiator.state(), state);
        assert_eq!(output, [0xa5; 64]);
        let mut storage = [0; 8];
        let mut responder = prepared_responder(&mut storage, state);
        if state != AssociationState::Idle {
            assert!(matches!(
                responder.receive_request(&[]),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if state != AssociationState::AwaitingAssociateResponse {
            assert!(matches!(
                responder.send_response(&response(AssociateResult::Accepted), &mut output),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if state != AssociationState::Associated {
            assert!(matches!(
                responder.receive_release(&[]),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if state != AssociationState::AwaitingReleaseResponse {
            assert!(matches!(
                responder
                    .send_release(release_response(ReleaseResponseReason::Normal), &mut output),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        if matches!(
            state,
            AssociationState::Idle | AssociationState::Closed | AssociationState::Aborted
        ) {
            assert!(matches!(
                responder.send_abort(abort(), &mut output),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
            assert!(matches!(
                responder.receive_abort(&[]),
                Err(BorrowedAssociationError::InvalidState { .. })
            ));
        }
        assert_eq!(responder.state(), state);
        assert_eq!(output, [0xa5; 64]);
    }
}
#[test]
fn abort_at_each_active_phase_and_malformed_abort_or_release_is_retryable() {
    for state in [
        AssociationState::AwaitingAssociateResponse,
        AssociationState::Associated,
        AssociationState::AwaitingReleaseResponse,
    ] {
        let mut is = [0; 8];
        let mut rs = [0; 8];
        let mut bytes = [0; 64];
        let mut initiator = prepared_initiator(&mut is, state);
        let mut responder = prepared_responder(&mut rs, state);
        assert!(initiator.receive_abort(&[0x64, 2, 0x80, 0]).is_err());
        assert!(responder.receive_abort(&[0x64, 2, 0x80, 0]).is_err());
        assert_eq!(initiator.state(), state);
        assert_eq!(responder.state(), state);
        let n = initiator.send_abort(abort(), &mut bytes).unwrap();
        responder.receive_abort(&bytes[..n]).unwrap();
        assert_eq!(initiator.state(), AssociationState::Aborted);
        assert_eq!(responder.state(), AssociationState::Aborted);
        let mut is = [0; 8];
        let mut rs = [0; 8];
        let mut initiator = prepared_initiator(&mut is, state);
        let mut responder = prepared_responder(&mut rs, state);
        let n = responder.send_abort(abort(), &mut bytes).unwrap();
        initiator.receive_abort(&bytes[..n]).unwrap();
        assert_eq!(initiator.state(), AssociationState::Aborted);
        assert_eq!(responder.state(), AssociationState::Aborted);
    }
    let mut storage = [0; 8];
    let mut initiator = prepared_initiator(&mut storage, AssociationState::AwaitingReleaseResponse);
    assert!(initiator.receive_release(&[0x63, 3, 0x80, 1, 2]).is_err());
    assert_eq!(initiator.state(), AssociationState::AwaitingReleaseResponse);
    let mut storage = [0; 8];
    let mut responder = prepared_responder(&mut storage, AssociationState::Associated);
    assert!(responder.receive_release(&[0x62, 3, 0x80, 1, 2]).is_err());
    assert_eq!(responder.state(), AssociationState::Associated);
}
#[test]
fn abort_and_release_capacity_failures_preserve_active_states() {
    let mut storage = [0xa5; 8];
    let mut initiator = prepared_initiator(&mut storage, AssociationState::Associated);
    let mut output = [0xa5; 64];
    assert!(matches!(
        initiator.send_release(release_request(), &mut output[..4]),
        Err(BorrowedAssociationError::Encoding(_))
    ));
    assert_eq!(initiator.state(), AssociationState::Associated);
    assert_eq!(output, [0xa5; 64]);
    assert!(matches!(
        initiator.send_abort(abort(), &mut output[..7]),
        Err(BorrowedAssociationError::Encoding(_))
    ));
    assert_eq!(initiator.state(), AssociationState::Associated);
    assert_eq!(output, [0xa5; 64]);
    let mut storage = [0xa5; 8];
    let mut responder = prepared_responder(&mut storage, AssociationState::AwaitingReleaseResponse);
    assert!(matches!(
        responder.send_release(
            release_response(ReleaseResponseReason::Normal),
            &mut output[..4]
        ),
        Err(BorrowedAssociationError::Encoding(_))
    ));
    assert_eq!(responder.state(), AssociationState::AwaitingReleaseResponse);
    assert_eq!(output, [0xa5; 64]);
    assert!(matches!(
        responder.send_abort(abort(), &mut output[..7]),
        Err(BorrowedAssociationError::Encoding(_))
    ));
    assert_eq!(responder.state(), AssociationState::AwaitingReleaseResponse);
    assert_eq!(output, [0xa5; 64]);
}
#[test]
fn incoming_quotas_and_late_request_errors_do_not_retain_context() {
    let mut storage = [0xa5; 8];
    let mut bytes = [0; 64];
    let n = encode_associate_request_into(&request(), &mut bytes).unwrap();
    let mut responder = BorrowedResponder::with_limits(
        &mut storage,
        DecodeLimits {
            max_apdu_size: n - 1,
            ..Default::default()
        },
    );
    assert!(matches!(
        responder.receive_request(&bytes[..n]),
        Err(BorrowedAssociationError::Acse(
            AcseError::ResourceLimitExceeded { .. }
        ))
    ));
    assert_eq!(responder.state(), AssociationState::Idle);
    assert_eq!(responder.requested_context(), None);
    assert_eq!(responder.into_storage(), &[0xa5; 8]);
    let mut responder = BorrowedResponder::new(&mut storage);
    assert!(
        responder
            .receive_request(&[0x60, 8, 0xa1, 4, 6, 2, 0x2a, 3, 0x80, 0])
            .is_err()
    );
    assert_eq!(responder.state(), AssociationState::Idle);
    assert_eq!(responder.into_storage(), &[0xa5; 8]);
    let mut initiator = BorrowedInitiator::with_limits(
        &mut storage,
        DecodeLimits {
            max_apdu_size: 19,
            ..Default::default()
        },
    );
    initiator.send_request(&request(), &mut bytes).unwrap();
    let n =
        encode_associate_response_into(&response(AssociateResult::Accepted), &mut bytes).unwrap();
    assert!(initiator.receive_response(&bytes[..n]).is_err());
    assert_eq!(
        initiator.state(),
        AssociationState::AwaitingAssociateResponse
    );
    assert_eq!(initiator.requested_context(), Some(oid()));
}
#[test]
fn context_storage_is_bounded_by_encoded_oid_bytes_not_fixed_arc_count() {
    let mut arcs = [u32::MAX; 128];
    arcs[0] = 2;
    arcs[1] = u32::MAX - 80;
    let context = ObjectIdentifierRef::from_arcs(&arcs).unwrap();
    let mut request = request();
    request.application_context = context;
    let required = context.encoded_contents_len();
    let mut storage = [0xa5; 1024];
    let mut output = [0; 1024];
    let mut initiator = BorrowedInitiator::new(&mut storage[..required]);
    let n = initiator.send_request(&request, &mut output).unwrap();
    assert_eq!(initiator.requested_context(), Some(context));
    let mut storage = [0xa5; 1024];
    let mut responder = BorrowedResponder::new(&mut storage[..required]);
    responder.receive_request(&output[..n]).unwrap();
    assert_eq!(responder.requested_context(), Some(context));
}
#[cfg(feature = "alloc")]
#[test]
fn interoperates_with_owned_peers_in_both_directions() {
    use openiec61850_acse::connection::{Initiator, Responder};
    use openiec61850_ber::ObjectIdentifier;
    let context = ObjectIdentifier::new(vec![1, 2, 3]).unwrap();
    let mut owned = Responder::new();
    let mut storage = [0; 8];
    let mut core = BorrowedInitiator::new(&mut storage);
    let mut bytes = [0; 64];
    let n = core.send_request(&request(), &mut bytes).unwrap();
    owned.receive_request(&bytes[..n]).unwrap();
    let mut output = Vec::new();
    owned
        .send_response(
            AssociateResponse {
                application_context: &context,
                result: AssociateResult::Accepted,
                diagnostic: AssociateDiagnostic::User(0),
                responding: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut output,
        )
        .unwrap();
    core.receive_response(&output).unwrap();
    assert_eq!(core.state(), owned.state());
    let n = core.send_release(release_request(), &mut bytes).unwrap();
    owned.receive_release(&bytes[..n]).unwrap();
    output.clear();
    owned
        .send_release(
            ReleaseResponse {
                reason: Some(ReleaseResponseReason::NotFinished),
                user_information: &[],
            },
            &mut output,
        )
        .unwrap();
    core.receive_release(&output).unwrap();
    assert_eq!(core.state(), owned.state());
    let n = core.send_abort(abort(), &mut bytes).unwrap();
    owned.receive_abort(&bytes[..n]).unwrap();
    assert_eq!(core.state(), owned.state());
    let mut owned = Initiator::new();
    let mut storage = [0; 8];
    let mut core = BorrowedResponder::new(&mut storage);
    output.clear();
    owned
        .send_request(
            AssociateRequest {
                application_context: &context,
                called: None,
                calling: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut output,
        )
        .unwrap();
    core.receive_request(&output).unwrap();
    let n = core
        .send_response(&response(AssociateResult::Accepted), &mut bytes)
        .unwrap();
    owned.receive_response(&bytes[..n]).unwrap();
    assert_eq!(core.state(), owned.state());
    output.clear();
    owned
        .send_release(
            ReleaseRequest {
                reason: Some(ReleaseRequestReason::Normal),
                user_information: &[],
            },
            &mut output,
        )
        .unwrap();
    core.receive_release(&output).unwrap();
    let n = core
        .send_release(release_response(ReleaseResponseReason::Normal), &mut bytes)
        .unwrap();
    owned.receive_release(&bytes[..n]).unwrap();
    assert_eq!(core.state(), owned.state());
}
