//! Automatic domain-catalog transitions and caller identity lifetime.
use super::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one original association checks domain catalog completion, exact unsorted markers, admission and partial cancellation"
)]
fn automatic_catalog_admission_and_lifecycle_are_atomic() {
    for case in 0..7 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut name_slots = [[CallerNameListSlot::EMPTY; 2]; 2];
        let mut name_bytes = [[0x55; 8]; 2];
        let mut schema_bytes = [[[0x66; 128]; 2]; 2];
        let [bytes0, bytes1] = &mut schema_bytes;
        let mut schemas0 = bytes0
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let mut schemas1 = bytes1
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let [slots0, slots1] = &mut name_slots;
        let [names0, names1] = &mut name_bytes;
        let mut domain_bytes = [[0x77; 8]; 2];
        let [domain0, domain1] = &mut domain_bytes;
        let mut plans = [
            CallerMmsDiscoveryPlan::new_domain(
                names(ObjectScope::VmdSpecific, slots0, names0),
                &mut schemas0,
                domain0,
                limits(),
            )
            .unwrap(),
            CallerMmsDiscoveryPlan::new_domain(
                names(ObjectScope::VmdSpecific, slots1, names1),
                &mut schemas1,
                domain1,
                limits(),
            )
            .unwrap(),
        ];
        let mut catalog_slots = [CallerNameListSlot::EMPTY; 2];
        let mut catalog_bytes = [0x88; 16];
        let catalog = CallerNameListScan::new(
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            CallerNameListScanLimits {
                max_identifiers: 2,
                max_name_bytes: 16,
                page: NameListLimits {
                    max_identifiers: 2,
                    max_identifier_length: 8,
                },
                ..CallerNameListScanLimits::default()
            },
            50,
            &mut catalog_slots,
            &mut catalog_bytes,
        )
        .unwrap();

        {
            let mut batch = CallerMmsDiscoveryBatch::discover_domains(
                catalog,
                &mut plans,
                CallerMmsDiscoveryBatchLimits {
                    max_name_bytes: if case == 3 { 5 } else { 64 },
                    ..CallerMmsDiscoveryBatchLimits::default()
                },
            )
            .unwrap();
            assert_eq!(batch.scope_count(), 0);
            assert_eq!(batch.scope(0), None);
            assert!(batch.discovering_domains());
            let mut operations = [MmsOperationSlot::EMPTY; 2];
            let mut client = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(1),
            )
            .unwrap();
            let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
            assert_eq!(session.scope_index(), None);
            if case == 2 {
                while session
                    .acse_mut()
                    .queue_data::<Infallible>(&[0xa3, 0])
                    .is_ok()
                {}
                assert!(session.queue_next_fresh::<Infallible>(1).is_err());
                assert_eq!(session.pending_id(), None);
                assert_eq!(session.usage(), CallerMmsDiscoveryBatchUsage::default());
                drop(drain_acse(session.acse_mut(), 1));
            }
            assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 1);
            let mut wire = drain_acse(session.acse_mut(), 1);
            let BorrowedMmsEvent::Data(request) = super::super::super::event(&mut right, &mut wire)
            else {
                panic!("catalog")
            };
            let (_, query) = decode_get_name_list_request(request).unwrap();
            assert_eq!(query.object_class, ObjectClass::Domain);
            assert_eq!(query.object_scope, ObjectScope::VmdSpecific);
            assert_eq!(query.continue_after, None);
            if case == 0 {
                name_reply(&mut session, &mut right, 1, &[], false);
                session.accept_response::<Infallible>(1).unwrap();
                assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
                assert_eq!(session.usage().completed_scopes, 0);
                assert_eq!(session.usage().discovery.names.pages, 1);
                assert!(!session.discovering_domains());
                drop(session);
                assert_eq!(batch.scope_count(), 0);
                assert_eq!(batch.variable_count(0), None);
                assert!(batch.variable(0, 0).is_err());
            } else {
                if case == 2 {
                    name_reply(&mut session, &mut right, 2, &[b"LDZ"], false);
                    assert!(session.accept_response::<Infallible>(1).is_err());
                    assert_eq!(session.pending_id(), Some(1));
                    session.discard_pending_pdu();
                    let mut malformed = [0; 128];
                    let length =
                        encode_get_name_list_response_into(1, &[b"LDZ"], false, &mut malformed)
                            .unwrap();
                    let position = malformed[..length]
                        .windows(3)
                        .position(|bytes| bytes == b"LDZ")
                        .unwrap();
                    malformed[position] = 0xff;
                    response(&mut session, &mut right, &malformed[..length]);
                    assert!(session.accept_response::<Infallible>(1).is_err());
                    assert_eq!(session.usage(), CallerMmsDiscoveryBatchUsage::default());
                    assert_eq!(session.pending_id(), Some(1));
                    session.discard_pending_pdu();
                }
                name_reply(
                    &mut session,
                    &mut right,
                    1,
                    &[b"LDZ"],
                    case != 2 && case != 3,
                );
                if case == 3 {
                    assert!(session.accept_response::<Infallible>(1).is_err());
                    assert_eq!(session.usage(), CallerMmsDiscoveryBatchUsage::default());
                    assert_eq!(session.pending_id(), Some(1));
                    session.cancel::<Infallible>().unwrap();
                } else {
                    session.accept_response::<Infallible>(1).unwrap();
                    assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 2);
                    let mut wire = drain_acse(session.acse_mut(), 1);
                    let BorrowedMmsEvent::Data(request) =
                        super::super::super::event(&mut right, &mut wire)
                    else {
                        panic!("next step")
                    };
                    let (_, query) = decode_get_name_list_request(request).unwrap();
                    if case == 2 {
                        assert_eq!(query.object_class, ObjectClass::NamedVariable);
                        assert_eq!(query.object_scope, ObjectScope::DomainSpecific(b"LDZ"));
                        name_reply(&mut session, &mut right, 2, &[b"v"], false);
                        session.accept_response::<Infallible>(1).unwrap();
                    } else {
                        assert_eq!(query.object_class, ObjectClass::Domain);
                        assert_eq!(query.object_scope, ObjectScope::VmdSpecific);
                        assert_eq!(query.continue_after, Some(b"LDZ".as_slice()));
                        if case == 1 {
                            let before = session.usage();
                            name_reply(&mut session, &mut right, 2, &[b"LDZ"], false);
                            assert!(session.accept_response::<Infallible>(1).is_err());
                            assert_eq!(session.usage(), before);
                            assert_eq!(session.pending_id(), Some(2));
                            session.discard_pending_pdu();
                            name_reply(&mut session, &mut right, 2, &[b"LDA"], false);
                            session.accept_response::<Infallible>(1).unwrap();
                            assert!(!session.discovering_domains());
                        } else {
                            session
                                .queue_other::<Infallible>(
                                    90,
                                    80,
                                    BorrowedMmsRequest::Identify,
                                    VariableAccessLimits::default(),
                                )
                                .unwrap();
                            drop(drain_acse(session.acse_mut(), 1));
                            if case == 4 {
                                assert!(session.expire_into::<Infallible>(50, &mut []).is_err());
                                assert!(session.discovering_domains());
                                assert_eq!(session.pending_id(), Some(2));
                                let mut expired = [0; 1];
                                assert_eq!(
                                    session.expire_into::<Infallible>(50, &mut expired).unwrap(),
                                    1
                                );
                                assert_eq!(expired, [2]);
                            } else if case == 5 {
                                let mut output = [0; 128];
                                let len = encode_confirmed_error_into(
                                    ConfirmedErrorPdu {
                                        invoke_id: 2,
                                        modifier_position: None,
                                        service_error: openiec61850_mms::error_pdu::ServiceError {
                                            error_class: ErrorClass { class: 7, value: 3 },
                                            additional_code: None,
                                            additional_description: Some(b"hidden"),
                                            service_specific_information: None,
                                        },
                                    },
                                    ErrorPduLimits::default(),
                                    &mut output,
                                )
                                .unwrap();
                                response(&mut session, &mut right, &output[..len]);
                                let accepted = session.accept_response::<Infallible>(1).unwrap();
                                assert_eq!(accepted.scope_index, None);
                                assert!(accepted.negative.is_some());
                            }
                            assert_eq!(session.pending_operation(90), Some(MmsOperation::Identify));
                            session.cancel_other::<Infallible>(90).unwrap();
                        }
                    }
                    if case == 1 || case == 2 {
                        let count = if case == 1 { 2 } else { 1 };
                        for scope in 0..count {
                            if !(case == 2 && scope == 0) {
                                let id = session.queue_next_fresh::<Infallible>(1).unwrap();
                                let mut wire = drain_acse(session.acse_mut(), 1);
                                let BorrowedMmsEvent::Data(request) =
                                    super::super::super::event(&mut right, &mut wire)
                                else {
                                    panic!("variables")
                                };
                                let (_, query) = decode_get_name_list_request(request).unwrap();
                                assert_eq!(
                                    query.object_scope,
                                    ObjectScope::DomainSpecific(if scope == 0 {
                                        b"LDZ"
                                    } else {
                                        b"LDA"
                                    })
                                );
                                name_reply(&mut session, &mut right, id, &[b"v"], false);
                                session.accept_response::<Infallible>(1).unwrap();
                            }
                            let id = session.queue_next_fresh::<Infallible>(1).unwrap();
                            let mut wire = drain_acse(session.acse_mut(), 1);
                            let BorrowedMmsEvent::Data(request) =
                                super::super::super::event(&mut right, &mut wire)
                            else {
                                panic!("schema")
                            };
                            let (_, name) = decode_request(request, TypeLimits::default()).unwrap();
                            assert_eq!(
                                name,
                                ObjectName::DomainSpecific {
                                    domain_id: if scope == 0 { b"LDZ" } else { b"LDA" },
                                    item_id: b"v"
                                }
                            );
                            schema_reply(
                                &mut session,
                                &mut right,
                                id,
                                &BorrowedTypeDescription::Boolean,
                            );
                            session.accept_response::<Infallible>(1).unwrap();
                        }
                        assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
                        assert_eq!(session.usage().completed_scopes, count);
                        assert_eq!(session.usage().discovery.names.name_bytes, count * 7);
                    }
                }
                drop(session);
                if case == 6 {
                    client.cancel::<Infallible>(2).unwrap();
                }
                if case == 1 || case == 2 {
                    assert_eq!(batch.scope_count(), if case == 1 { 2 } else { 1 });
                    assert_eq!(
                        batch.variable(0, 0).unwrap().name,
                        ObjectName::DomainSpecific {
                            domain_id: b"LDZ",
                            item_id: b"v"
                        }
                    );
                } else {
                    assert_eq!(batch.state(), CallerMmsDiscoveryState::Cancelled);
                    assert_eq!(batch.usage(), CallerMmsDiscoveryBatchUsage::default());
                    assert_eq!(batch.scope(0), None);
                    assert!(batch.variable(0, 0).is_err());
                }
            }
        }
        if case == 1 || case == 2 {
            assert_eq!(
                plans[0].variable(0).unwrap().name,
                ObjectName::DomainSpecific {
                    domain_id: b"LDZ",
                    item_id: b"v"
                }
            );
        } else {
            assert_eq!(domain_bytes, [[0x77; 8]; 2]);
            assert_eq!(schema_bytes, [[[0x66; 128]; 2]; 2]);
        }
    }
}
