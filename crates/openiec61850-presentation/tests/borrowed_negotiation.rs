//! Public caller-storage negotiation and lifecycle acceptance regressions.
use openiec61850_ber::ObjectIdentifierRef;
use openiec61850_presentation::{connection::*, *};

fn oid(arcs: &[u32]) -> ObjectIdentifierRef<'_> {
    ObjectIdentifierRef::from_arcs(arcs).unwrap()
}
fn context<'a>(syntaxes: &'a [ObjectIdentifierRef<'a>]) -> BorrowedContextDefinition<'a> {
    BorrowedContextDefinition {
        identifier: 3,
        abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
        transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(syntaxes),
    }
}

fn request<'a>(contexts: &'a [BorrowedContextDefinition<'a>]) -> BorrowedConnectRequest<'a> {
    BorrowedConnectRequest {
        calling_selector: Some(&[1]),
        called_selector: Some(&[2]),
        contexts: BorrowedContexts::from_slice(contexts),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0x60, 0],
        }),
    }
}
fn result(syntax: ObjectIdentifierRef<'_>) -> BorrowedContextResult<'_> {
    BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(syntax),
        provider_reason: None,
    }
}
fn accept<'a>(results: &'a [BorrowedContextResult<'a>]) -> BorrowedConnectAccept<'a> {
    BorrowedConnectAccept {
        responding_selector: Some(&[2]),
        context_results: BorrowedContextResults::from_slice(results),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0x61, 0],
        }),
    }
}
#[test]
fn establish_after_reusing_cp_source_and_output_and_return_storage() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    let mut initiator_storage = [0xa5; 128];
    let mut responder_storage = [0xb5; 128];
    let initiator_pointer = initiator_storage.as_ptr();
    let mut initiator = BorrowedInitiator::new(&mut initiator_storage, DecodeLimits::default());
    let mut responder = BorrowedResponder::new(&mut responder_storage, DecodeLimits::default());
    let mut cp = [0; 256];
    let length = initiator
        .send_request_into(request(&contexts), &mut cp)
        .unwrap();
    let decoded = responder.receive_request(&cp[..length]).unwrap();
    assert_eq!(decoded.contexts, BorrowedContexts::from_slice(&contexts));
    assert_eq!(decoded.user_data.unwrap().single_asn1_type, &[0x60, 0]);
    cp.fill(0xcc);
    assert_eq!(
        responder.proposed_contexts().unwrap(),
        BorrowedContexts::from_slice(&contexts)
    );
    let results = [result(oid(&[2, 1, 1]))];
    let length = responder
        .send_accept_into(accept(&results), &mut cp)
        .unwrap();
    let decoded = initiator.receive_accept(&cp[..length]).unwrap();
    assert_eq!(
        decoded.context_results,
        BorrowedContextResults::from_slice(&results)
    );
    assert_eq!(initiator.state(), ConnectionState::Established);
    assert_eq!(responder.state(), ConnectionState::Established);
    assert!(!format!("{initiator:?}").contains("9506"));
    let storage = initiator.into_storage();
    assert_eq!(storage.as_ptr(), initiator_pointer);
    assert!(storage[100..].iter().all(|byte| *byte == 0xa5));
    assert!(!storage.windows(2).any(|bytes| bytes == [0x60, 0]));
    assert_eq!(
        BorrowedInitiator::new(storage, DecodeLimits::default()).state(),
        ConnectionState::Idle
    );
}
#[test]
fn capacity_failures_are_atomic_for_both_buffers_and_state() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    let request = request(&contexts);
    let mut cp = [0; 256];
    let length = encode_connect_request_into(request, &mut cp).unwrap();
    for capacity in 0..length {
        let mut storage = [0xa5; 128];
        let mut output = [0xb5; 256];
        let mut initiator = BorrowedInitiator::new(&mut storage, DecodeLimits::default());
        assert!(
            initiator
                .send_request_into(request, &mut output[..capacity])
                .is_err()
        );
        assert_eq!(initiator.state(), ConnectionState::Idle);
        assert!(initiator.proposed_contexts().unwrap().is_empty());
        assert_eq!(initiator.into_storage(), &[0xa5; 128]);
        assert_eq!(output, [0xb5; 256]);
    }
    for capacity in 0..29 {
        let mut storage = [0xa5; 128];
        let mut output = [0xb5; 256];
        let mut initiator =
            BorrowedInitiator::new(&mut storage[..capacity], DecodeLimits::default());
        assert!(matches!(
            initiator.send_request_into(request, &mut output),
            Err(BorrowedConnectionError::StorageTooSmall { .. })
        ));
        assert_eq!(initiator.into_storage(), &vec![0xa5; capacity]);
        assert_eq!(output, [0xb5; 256]);
        let mut responder =
            BorrowedResponder::new(&mut storage[..capacity], DecodeLimits::default());
        assert!(matches!(
            responder.receive_request(&cp[..length]),
            Err(BorrowedConnectionError::StorageTooSmall { .. })
        ));
        assert_eq!(responder.state(), ConnectionState::Idle);
        assert_eq!(responder.into_storage(), &vec![0xa5; capacity]);
    }
}
#[test]
fn negotiation_rejections_leave_state_for_valid_retry() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    let mut left = [0; 128];
    let mut right = [0; 128];
    let mut cp = [0; 256];
    let mut initiator = BorrowedInitiator::new(&mut left, DecodeLimits::default());
    let mut responder = BorrowedResponder::new(&mut right, DecodeLimits::default());
    let count = initiator
        .send_request_into(request(&contexts), &mut cp)
        .unwrap();
    responder.receive_request(&cp[..count]).unwrap();
    let unoffered = [result(oid(&[1, 2, 3]))];
    let rejected = [BorrowedContextResult {
        result: ContextResultKind::UserRejection,
        transfer_syntax: None,
        provider_reason: None,
    }];
    for (results, error) in [
        (
            &unoffered[..],
            BorrowedConnectionError::UnofferedTransferSyntax(3),
        ),
        (
            &rejected[..],
            BorrowedConnectionError::UserDataOnUnacceptedContext(3),
        ),
        (
            &[][..],
            BorrowedConnectionError::ResultCountMismatch {
                proposed: 1,
                received: 0,
            },
        ),
    ] {
        let mut output = [0xa5; 256];
        assert_eq!(
            responder.send_accept_into(accept(results), &mut output),
            Err(error.clone())
        );
        assert_eq!(output, [0xa5; 256]);
        assert_eq!(responder.state(), ConnectionState::AwaitingAccept);
        let count = encode_connect_accept_into(accept(results), &mut output).unwrap();
        assert_eq!(initiator.receive_accept(&output[..count]), Err(error));
        assert_eq!(initiator.state(), ConnectionState::AwaitingAccept);
    }
    assert!(initiator.receive_accept(&[0x31, 0]).is_err());
    let results = [result(oid(&[2, 1, 1]))];
    let mut output = [0xa5; 256];
    assert!(
        responder
            .send_accept_into(accept(&results), &mut output[..1])
            .is_err()
    );
    assert_eq!(output, [0xa5; 256]);
    let count = responder
        .send_accept_into(accept(&results), &mut output)
        .unwrap();
    initiator.receive_accept(&output[..count]).unwrap();
}
#[test]
fn limits_and_invalid_proposals_preserve_idle_storage() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    for limits in [
        DecodeLimits {
            max_contexts: 0,
            ..DecodeLimits::default()
        },
        DecodeLimits {
            max_transfer_syntaxes_per_context: 0,
            ..DecodeLimits::default()
        },
        DecodeLimits {
            max_pdu_size: 1,
            ..DecodeLimits::default()
        },
    ] {
        let mut storage = [0xa5; 128];
        let mut output = [0xb5; 256];
        let mut initiator = BorrowedInitiator::new(&mut storage, limits);
        assert!(
            initiator
                .send_request_into(request(&contexts), &mut output)
                .is_err()
        );
        assert_eq!(initiator.into_storage(), &[0xa5; 128]);
        assert_eq!(output, [0xb5; 256]);
        let count = encode_connect_request_into(request(&contexts), &mut output).unwrap();
        let mut responder = BorrowedResponder::new(&mut storage, limits);
        assert!(responder.receive_request(&output[..count]).is_err());
        assert_eq!(responder.state(), ConnectionState::Idle);
        assert_eq!(responder.into_storage(), &[0xa5; 128]);
    }
    let invalid = [contexts[0], contexts[0]];
    let mut storage = [0xa5; 128];
    let mut output = [0xb5; 256];
    let mut initiator = BorrowedInitiator::new(&mut storage, DecodeLimits::default());
    assert!(
        initiator
            .send_request_into(request(&invalid), &mut output)
            .is_err()
    );
    assert_eq!(initiator.into_storage(), &[0xa5; 128]);
    assert_eq!(output, [0xb5; 256]);
}
#[test]
fn abort_lifecycle_and_invalid_state_are_atomic() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    let mut left = [0; 128];
    let mut right = [0; 128];
    let mut output = [0xa5; 256];
    let mut initiator = BorrowedInitiator::new(&mut left, DecodeLimits::default());
    let mut responder = BorrowedResponder::new(&mut right, DecodeLimits::default());
    let abort = BorrowedUserAbort {
        contexts: BorrowedContextMappings::from_slice(&[]),
        user_data: None,
    };
    assert!(initiator.send_user_abort_into(abort, &mut output).is_err());
    assert!(responder.receive_user_abort(&[0xa0, 0]).is_err());
    assert_eq!(output, [0xa5; 256]);
    let count = initiator
        .send_request_into(request(&contexts), &mut output)
        .unwrap();
    responder.receive_request(&output[..count]).unwrap();
    assert!(
        initiator
            .send_request_into(request(&contexts), &mut output)
            .is_err()
    );
    assert!(responder.receive_request(&output[..count]).is_err());
    assert!(
        initiator
            .send_user_abort_into(abort, &mut output[..1])
            .is_err()
    );
    assert!(responder.receive_user_abort(&[0xa0, 1, 0]).is_err());
    assert_eq!(responder.state(), ConnectionState::AwaitingAccept);
    let count = initiator.send_user_abort_into(abort, &mut output).unwrap();
    responder.receive_user_abort(&output[..count]).unwrap();
    assert_eq!(initiator.state(), ConnectionState::Aborted);
    assert_eq!(responder.state(), ConnectionState::Aborted);
    assert!(initiator.receive_provider_abort(&[0x30, 0]).is_err());
}

#[test]
fn established_abort_both_directions_preserves_state_on_failure() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    let results = [result(oid(&[2, 1, 1]))];
    let aru = BorrowedUserAbort {
        contexts: BorrowedContextMappings::from_slice(&[]),
        user_data: None,
    };
    let arp = ProviderAbort {
        reason: None,
        event_identifier: Some(0),
    };
    for (from_initiator, provider) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut left = [0; 128];
        let mut right = [0; 128];
        let mut output = [0; 256];
        let mut initiator = BorrowedInitiator::new(&mut left, DecodeLimits::default());
        let mut responder = BorrowedResponder::new(&mut right, DecodeLimits::default());
        let count = initiator
            .send_request_into(request(&contexts), &mut output)
            .unwrap();
        responder.receive_request(&output[..count]).unwrap();
        let count = responder
            .send_accept_into(accept(&results), &mut output)
            .unwrap();
        initiator.receive_accept(&output[..count]).unwrap();
        output.fill(0xa5);
        let invalid = ProviderAbort {
            reason: None,
            event_identifier: Some(33),
        };
        assert!(
            initiator
                .send_provider_abort_into(invalid, &mut output)
                .is_err()
        );
        assert!(
            responder
                .send_provider_abort_into(invalid, &mut output)
                .is_err()
        );
        assert!(
            initiator
                .send_provider_abort_into(arp, &mut output[..1])
                .is_err()
        );
        assert!(
            responder
                .send_provider_abort_into(arp, &mut output[..1])
                .is_err()
        );
        assert!(initiator.receive_provider_abort(&[0x30, 1, 0]).is_err());
        assert!(responder.receive_provider_abort(&[0x30, 1, 0]).is_err());
        assert_eq!(output, [0xa5; 256]);
        assert_eq!(initiator.state(), ConnectionState::Established);
        assert_eq!(responder.state(), ConnectionState::Established);
        match (from_initiator, provider) {
            (true, true) => {
                let count = initiator
                    .send_provider_abort_into(arp, &mut output)
                    .unwrap();
                assert_eq!(
                    responder.receive_provider_abort(&output[..count]).unwrap(),
                    arp
                );
            }
            (false, true) => {
                let count = responder
                    .send_provider_abort_into(arp, &mut output)
                    .unwrap();
                assert_eq!(
                    initiator.receive_provider_abort(&output[..count]).unwrap(),
                    arp
                );
            }
            (true, false) => {
                let count = initiator.send_user_abort_into(aru, &mut output).unwrap();
                responder.receive_user_abort(&output[..count]).unwrap();
            }
            (false, false) => {
                let count = responder.send_user_abort_into(aru, &mut output).unwrap();
                initiator.receive_user_abort(&output[..count]).unwrap();
            }
        }
        assert_eq!(initiator.state(), ConnectionState::Aborted);
        assert_eq!(responder.state(), ConnectionState::Aborted);
    }
}
#[test]
fn metadata_storage_is_independent_of_selector_and_payload_sizes() {
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [context(&syntaxes)];
    let payload = vec![0x5a; 65_536];
    let selectors = vec![0x2b; 256];
    let request = BorrowedConnectRequest {
        calling_selector: Some(&selectors),
        called_selector: Some(&selectors),
        contexts: BorrowedContexts::from_slice(&contexts),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &payload,
        }),
    };
    let mut output = vec![0; payload.len() + 1024];
    let mut left = [0; 29];
    let mut right = [0; 29];
    let mut initiator = BorrowedInitiator::new(&mut left, DecodeLimits::default());
    let mut responder = BorrowedResponder::new(&mut right, DecodeLimits::default());
    let count = initiator.send_request_into(request, &mut output).unwrap();
    responder.receive_request(&output[..count]).unwrap();
    output.fill(0);
    assert_eq!(initiator.proposed_contexts().unwrap(), request.contexts);
    assert_eq!(responder.proposed_contexts().unwrap(), request.contexts);
}
