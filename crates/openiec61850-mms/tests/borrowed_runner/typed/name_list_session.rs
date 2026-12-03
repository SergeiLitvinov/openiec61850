//! Live fragmented name-list continuation, routing and lifecycle regressions.
use super::*;

fn event<'a>(
    session: &'a mut CallerMmsNameListSession<'_, '_, '_, '_, '_, '_, '_>,
    wire: &mut Wire,
) -> BorrowedMmsEvent<'a> {
    loop {
        session
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        if wire.offset == wire.bytes.len() {
            break;
        }
        assert!(session.process_next::<Infallible>(1).unwrap().is_none());
    }
    session.process_next::<Infallible>(1).unwrap().unwrap()
}
fn limits() -> CallerNameListScanLimits {
    CallerNameListScanLimits {
        max_identifiers: 4,
        max_name_bytes: 32,
        ..CallerNameListScanLimits::default()
    }
}
fn page(
    session: &mut CallerMmsNameListSession<'_, '_, '_, '_, '_, '_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    names: &[&[u8]],
    more: bool,
) {
    let mut output = [0; 128];
    let len = encode_get_name_list_response_into(id, names, more, &mut output).unwrap();
    right.queue_data::<Infallible>(&output[..len]).unwrap();
    assert!(matches!(
        event(session, &mut drain(right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live association verifies routing, copied continuation and atomic rejected-page ownership"
)]
fn continuation_routing_and_rejected_page_preserve_original_operation() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(17),
    )
    .unwrap();
    let mut slots = [CallerNameListSlot::EMPTY; 4];
    let mut bytes = [0x55; 32];
    let mut scan = CallerNameListScan::new(
        ObjectClass::NamedVariableList,
        ObjectScope::DomainSpecific(b"LD0"),
        limits(),
        50,
        &mut slots,
        &mut bytes,
    )
    .unwrap();
    let mut session = client.bind_name_list_scan(&mut scan, 1).unwrap();
    assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 17);
    let mut wire = drain_acse(session.acse_mut(), 1);
    let BorrowedMmsEvent::Data(request) = super::super::event(&mut right, &mut wire) else {
        panic!("request")
    };
    let (_, query) = decode_get_name_list_request(request).unwrap();
    assert_eq!(query.continue_after, None);
    assert_eq!(query.object_scope, ObjectScope::DomainSpecific(b"LD0"));
    assert!(
        session
            .queue_other::<Infallible>(
                30,
                80,
                BorrowedMmsRequest::GetNameList(query),
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert!(
        session
            .queue_other::<Infallible>(
                30,
                80,
                BorrowedMmsRequest::Raw(ConfirmedService {
                    tag_number: 1,
                    constructed: true,
                    contents: &[]
                }),
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert_eq!(
        session
            .queue_other_fresh::<Infallible>(
                80,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .unwrap(),
        18
    );
    drop(drain_acse(session.acse_mut(), 1));
    let mut output = [0; 128];
    let len = super::service_response(18, MmsOperation::Identify, &mut output);
    right.queue_data::<Infallible>(&output[..len]).unwrap();
    assert!(matches!(
        event(&mut session, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(session.accept_response::<Infallible>(2).is_err());
    assert_eq!(session.pending_count(), 2);
    session
        .accept_other_response::<Infallible>(2, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(session.pending_id(), Some(17));
    page(&mut session, &mut right, 17, &[b"z"], true);
    assert!(
        session
            .accept_other_response::<Infallible>(2, MmsResponseLimits::default())
            .is_err()
    );
    session.accept_response::<Infallible>(2).unwrap();
    assert_eq!(session.usage().pages, 1);
    assert_eq!(session.queue_next_fresh::<Infallible>(3).unwrap(), 19);
    let mut wire = drain_acse(session.acse_mut(), 1);
    let BorrowedMmsEvent::Data(request) = super::super::event(&mut right, &mut wire) else {
        panic!("request")
    };
    let (_, query) = decode_get_name_list_request(request).unwrap();
    assert_eq!(query.continue_after, Some(b"z".as_slice()));
    page(&mut session, &mut right, 19, &[b"z"], false);
    assert!(session.accept_response::<Infallible>(4).is_err());
    assert_eq!(session.pending_id(), Some(19));
    assert_eq!(session.pending_count(), 1);
    assert_eq!(session.usage().pages, 1);
    session.discard_pending_pdu();
    page(&mut session, &mut right, 19, &[b"a"], false);
    session.accept_response::<Infallible>(4).unwrap();
    assert_eq!(session.state(), CallerNameListScanState::Complete);
    assert_eq!(session.pending_count(), 0);
    drop(session);
    assert_eq!(scan.identifier(0).unwrap(), b"z");
    assert_eq!(scan.identifier(1).unwrap(), b"a");
}

#[test]
fn insufficient_expiry_storage_is_atomic_and_independent_deadline_survives() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut slots = [CallerNameListSlot::EMPTY; 4];
    let mut bytes = [0x55; 32];
    let mut scan = CallerNameListScan::new(
        ObjectClass::NamedVariable,
        ObjectScope::VmdSpecific,
        limits(),
        50,
        &mut slots,
        &mut bytes,
    )
    .unwrap();
    let mut session = client.bind_name_list_scan(&mut scan, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    session
        .queue_other::<Infallible>(
            2,
            80,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    assert!(session.expire_into::<Infallible>(50, &mut []).is_err());
    assert_eq!(session.pending_count(), 2);
    assert_eq!(session.state(), CallerNameListScanState::Active);
    let mut expired = [0; 1];
    assert_eq!(
        session.expire_into::<Infallible>(50, &mut expired).unwrap(),
        1
    );
    assert_eq!(expired, [1]);
    assert_eq!(session.state(), CallerNameListScanState::Cancelled);
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.pending_operation(2), Some(MmsOperation::Identify));
    session.cancel_other::<Infallible>(2).unwrap();
    assert_eq!(session.pending_count(), 0);
}

#[test]
fn partial_names_survive_refused_shutdown_and_are_discarded_on_terminal_shutdown() {
    for conclude in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
        let mut slots = [CallerNameListSlot::EMPTY; 4];
        let mut bytes = [0x55; 32];
        let mut scan = CallerNameListScan::new(
            ObjectClass::Journal,
            ObjectScope::AssociationSpecific,
            limits(),
            50,
            &mut slots,
            &mut bytes,
        )
        .unwrap();
        let mut session = client.bind_name_list_scan(&mut scan, 1).unwrap();
        session.queue_next::<Infallible>(1, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        page(&mut session, &mut right, 1, &[b"log"], true);
        session.accept_response::<Infallible>(1).unwrap();
        exercise_bound_shutdown!(
            session,
            right,
            event,
            conclude,
            {
                assert_eq!(session.state(), CallerNameListScanState::Active);
                assert_eq!(session.usage().pages, 1);
            },
            {
                assert_eq!(session.state(), CallerNameListScanState::Cancelled);
                assert_eq!(session.usage().pages, 0);
            }
        );
        assert_eq!(session.state(), CallerNameListScanState::Cancelled);
        drop(session);
        assert!(scan.identifier(0).is_err());
    }
}

#[test]
fn negative_reply_cancels_only_scan_and_drop_requires_explicit_pending_cleanup() {
    for negative in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
        let mut slots = [CallerNameListSlot::EMPTY; 4];
        let mut bytes = [0x55; 32];
        let mut scan = CallerNameListScan::new(
            ObjectClass::NamedVariableList,
            ObjectScope::VmdSpecific,
            limits(),
            50,
            &mut slots,
            &mut bytes,
        )
        .unwrap();
        let mut session = client.bind_name_list_scan(&mut scan, 1).unwrap();
        session.queue_next::<Infallible>(1, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        session
            .queue_other::<Infallible>(
                2,
                80,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        if negative {
            let mut output = [0; 128];
            let len = encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 1,
                    modifier_position: None,
                    service_error: openiec61850_mms::error_pdu::ServiceError {
                        error_class: ErrorClass { class: 7, value: 3 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut output,
            )
            .unwrap();
            right.queue_data::<Infallible>(&output[..len]).unwrap();
            assert!(matches!(
                event(&mut session, &mut drain(&mut right, 1)),
                BorrowedMmsEvent::Data(_)
            ));
            assert!(matches!(
                session.accept_response::<Infallible>(1).unwrap().value,
                BorrowedMmsResponseValue::Negative(_)
            ));
            assert_eq!(session.pending_id(), None);
            assert_eq!(session.state(), CallerNameListScanState::Cancelled);
        }
        drop(session);
        assert_eq!(scan.state(), CallerNameListScanState::Cancelled);
        assert_eq!(client.pending_operation(2), Some(MmsOperation::Identify));
        if !negative {
            assert_eq!(client.pending_operation(1), Some(MmsOperation::GetNameList));
            client.cancel::<Infallible>(1).unwrap();
        }
        client.cancel::<Infallible>(2).unwrap();
        assert_eq!(client.pending_count(), 0);
        assert!(client.bind_name_list_scan(&mut scan, 2).is_err());
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live handshake verifies the shared caller-directory server dispatcher and complete client scan"
)]
fn caller_directory_dispatch_and_full_scan_share_the_existing_live_stack() {
    use openiec61850_mms::server::*;
    struct Permit;
    impl CallerNamedListDirectoryPolicy for Permit {
        fn authorize_directory(&mut self, _: CallerNamedListDirectoryRequest<'_>) -> bool {
            true
        }
        fn authorize_directory_entry(
            &mut self,
            _: CallerNamedListDirectoryEntryAccess<'_>,
        ) -> bool {
            true
        }
    }
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut definitions = [[0; 128]; 3];
    let mut list_slots = definitions
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default()).unwrap();
    let members = [ObjectName::VmdSpecific(b"x")];
    for (name, owner) in [(b"z".as_slice(), 7), (b"a", 7), (b"foreign", 8)] {
        registry
            .define(
                BorrowedNamedVariableList {
                    name: ObjectName::AssociationSpecific(name),
                    variables: BorrowedVariables::from_names(&members),
                },
                Some(owner),
                true,
            )
            .unwrap();
    }
    let mut workspace = [0usize; 3];
    let mut policy = Permit;
    let directory_limits = CallerNamedListDirectoryLimits {
        page: NameListLimits {
            max_identifiers: 1,
            ..NameListLimits::default()
        },
        max_response_bytes: 32,
        ..CallerNamedListDirectoryLimits::default()
    };
    let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
        let BorrowedMmsRequest::GetNameList(query) = request.value else {
            return Err(CallerNamedListDirectoryError::UnsupportedClass);
        };
        registry.encode_directory_response_authorized_into(
            CallerNamedListDirectoryRequest {
                invoke_id: request.invoke_id,
                query,
                association: 7,
            },
            directory_limits,
            &mut policy,
            &mut workspace,
            output,
        )
    };
    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut slots = [CallerNameListSlot::EMPTY; 4];
    let mut bytes = [0; 32];
    let mut scan = CallerNameListScan::new(
        ObjectClass::NamedVariableList,
        ObjectScope::AssociationSpecific,
        limits(),
        50,
        &mut slots,
        &mut bytes,
    )
    .unwrap();
    let mut session = client.bind_name_list_scan(&mut scan, 1).unwrap();
    for id in [127, 128] {
        session.queue_next::<Infallible>(id, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        assert!(matches!(
            event(&mut session, &mut drain(&mut right, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        session.accept_response::<Infallible>(1).unwrap();
    }
    assert_eq!(session.state(), CallerNameListScanState::Complete);
    assert_eq!(session.pending_count(), 0);
    drop(session);
    assert_eq!(scan.identifier(0).unwrap(), b"a");
    assert_eq!(scan.identifier(1).unwrap(), b"z");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one caller-buffer association verifies model domain discovery through the existing dispatcher and complete scan"
)]
fn model_domain_discovery_uses_existing_server_dispatch_and_client_continuation() {
    use openiec61850_mms::server::*;
    use openiec61850_mms::variable_access::type_description::TypeLimits;
    struct Permit;
    impl CallerMmsModelDirectoryPolicy for Permit {
        fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
            true
        }
        fn authorize_model_directory_candidate(
            &mut self,
            _: CallerMmsModelDirectoryCandidate<'_>,
        ) -> bool {
            true
        }
    }
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"LD1",
            item_id: b"x",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"a",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"b",
        },
    ];
    let mut bytes = [[0x85, 1, 1, 0x55]; 3];
    let mut index = 0;
    let mut rows = bytes.each_mut().map(|bytes| {
        let row = CallerMmsVariable::new(
            names[index],
            CallerMmsValue::attach(bytes, 3, None, DataLimits::default(), TypeLimits::default())
                .unwrap(),
            true,
        );
        index += 1;
        row
    });
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut workspace = [usize::MAX; 3];
    let mut policy = Permit;
    let page_limits = CallerMmsDirectoryLimits {
        page: NameListLimits {
            max_identifiers: 1,
            ..NameListLimits::default()
        },
        max_response_bytes: 32,
        ..CallerMmsDirectoryLimits::default()
    };
    let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
        let BorrowedMmsRequest::GetNameList(query) = request.value else {
            return Err(CallerMmsModelDirectoryError::UnsupportedQuery);
        };
        model.encode_directory_response_authorized_into(
            CallerMmsModelDirectoryRequest {
                invoke_id: request.invoke_id,
                query,
                association: 7,
            },
            page_limits,
            &mut policy,
            &mut workspace,
            output,
        )
    };
    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut scan_slots = [CallerNameListSlot::EMPTY; 4];
    let mut scan_bytes = [0; 32];
    let mut scan = CallerNameListScan::new(
        ObjectClass::Domain,
        ObjectScope::VmdSpecific,
        limits(),
        50,
        &mut scan_slots,
        &mut scan_bytes,
    )
    .unwrap();
    let mut session = client.bind_name_list_scan(&mut scan, 1).unwrap();
    for id in [127, 128] {
        session.queue_next::<Infallible>(id, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        assert!(matches!(
            event(&mut session, &mut drain(&mut right, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        session.accept_response::<Infallible>(1).unwrap();
    }
    assert_eq!(session.state(), CallerNameListScanState::Complete);
    assert_eq!(session.pending_count(), 0);
    drop(session);
    assert_eq!(scan.identifier(0).unwrap(), b"LD0");
    assert_eq!(scan.identifier(1).unwrap(), b"LD1");
}
