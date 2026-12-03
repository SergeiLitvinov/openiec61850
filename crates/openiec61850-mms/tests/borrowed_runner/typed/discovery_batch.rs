//! Whole-batch storage and operation ownership across configured domains.
use super::*;
use crate::SubscriptionTransmit;
use openiec61850_mms::variable_access::type_description::*;
use openiec61850_platform::{NeverCancel, OperationContext};
fn event<'a>(
    session: &'a mut CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    wire: &mut Wire,
) -> BorrowedMmsEvent<'a> {
    assert_eq!(wire.chunk, 1);
    while wire.offset + 1 < wire.bytes.len() {
        assert!(session.poll_next(wire, context()).unwrap().event.is_none());
    }
    session.poll_next(wire, context()).unwrap().event.unwrap()
}
fn limits() -> CallerMmsDiscoveryLimits {
    CallerMmsDiscoveryLimits {
        max_attribute_bytes: 128,
        max_total_attribute_bytes: 256,
        ..CallerMmsDiscoveryLimits::default()
    }
}
fn names<'a>(
    scope: ObjectScope<'a>,
    slots: &'a mut [CallerNameListSlot],
    bytes: &'a mut [u8],
) -> CallerNameListScan<'a, 'a> {
    CallerNameListScan::new(
        ObjectClass::NamedVariable,
        scope,
        CallerNameListScanLimits {
            max_identifiers: 2,
            max_name_bytes: 8,
            ..CallerNameListScanLimits::default()
        },
        50,
        slots,
        bytes,
    )
    .unwrap()
}
fn response(
    session: &mut CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    bytes: &[u8],
) {
    right.queue_data::<Infallible>(bytes).unwrap();
    assert!(matches!(
        event(session, &mut drain(right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
}
fn name_reply(
    session: &mut CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    names: &[&[u8]],
    more: bool,
) {
    let mut output = [0; 128];
    let len = encode_get_name_list_response_into(id, names, more, &mut output).unwrap();
    response(session, right, &output[..len]);
}
fn schema_reply(
    session: &mut CallerMmsDiscoveryBatchSession<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    schema: &BorrowedTypeDescription<'_>,
) {
    let mut output = [0; 128];
    let len = encode_response_into(
        id,
        BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(schema),
        },
        TypeLimits::default(),
        &mut output,
    )
    .unwrap();
    response(session, right, &output[..len]);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "same original association exercises cross-scope budget, negative, expiry and drop ownership"
)]
fn partial_completed_scopes_are_discarded_on_budget_negative_expiry_and_drop() {
    for case in 0..10 {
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
        let mut plans = [
            CallerMmsDiscoveryPlan::new(
                names(ObjectScope::DomainSpecific(b"LD0"), slots0, names0),
                &mut schemas0,
                limits(),
            )
            .unwrap(),
            CallerMmsDiscoveryPlan::new(
                names(ObjectScope::DomainSpecific(b"LD1"), slots1, names1),
                &mut schemas1,
                limits(),
            )
            .unwrap(),
        ];
        let mut scratch = [0; 128];
        let first = encode_response_into(
            2,
            BorrowedVariableAttributes {
                deletable: false,
                description: BorrowedType::from_node(&BorrowedTypeDescription::Boolean),
            },
            TypeLimits::default(),
            &mut scratch,
        )
        .unwrap();
        let mut policy = CallerMmsDiscoveryBatchLimits::default();
        match case {
            0 => policy.max_pages = 1,
            1 => policy.max_identifiers = 1,
            2 => policy.max_name_bytes = 1,
            3 => policy.max_attribute_bytes = first + 1,
            7 => policy.max_attribute_bytes = first,
            _ => {}
        }
        {
            let mut batch = CallerMmsDiscoveryBatch::new(&mut plans, 50, policy).unwrap();
            assert_eq!(batch.scope_count(), 2);
            assert_eq!(batch.scope(1), Some(ObjectScope::DomainSpecific(b"LD1")));
            assert!(batch.variable(0, 0).is_err());
            let mut operations = [MmsOperationSlot::EMPTY; 2];
            let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
            let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
            session.queue_next::<Infallible>(1, 1).unwrap();
            if case == 9 {
                struct ExpiredClock;
                impl openiec61850_platform::MonotonicClock for ExpiredClock {
                    fn now_ms(&self) -> u64 {
                        50
                    }
                }
                let mut wire = SubscriptionTransmit(Wire {
                    chunk: 1,
                    ..Wire::default()
                });
                let stopped = OperationContext::new(100, &ExpiredClock, &NeverCancel);
                assert!(matches!(
                    session.poll_next(&mut wire, stopped),
                    Err(openiec61850_mms::runner::CallerMmsPollError::Stream(
                        openiec61850_osi::TpktStreamError::Stopped(
                            openiec61850_platform::OperationStop::DeadlineElapsed
                        )
                    ))
                ));
                assert_eq!(session.pending_id(), Some(1));
                assert_eq!(session.pending_count(), 1);
                assert_eq!(wire.0.bytes, [] as [u8; 0]);
                session.cancel::<Infallible>().unwrap();
                assert_eq!(session.pending_count(), 0);
                continue;
            }
            drop(drain_acse(session.acse_mut(), 1));
            name_reply(&mut session, &mut right, 1, &[b"a"], false);
            session.accept_response::<Infallible>(1).unwrap();
            session.queue_next::<Infallible>(2, 1).unwrap();
            drop(drain_acse(session.acse_mut(), 1));
            schema_reply(
                &mut session,
                &mut right,
                2,
                &BorrowedTypeDescription::Boolean,
            );
            session.accept_response::<Infallible>(1).unwrap();
            assert_eq!(session.usage().completed_scopes, 1);
            assert_eq!(session.scope_index(), Some(1));
            assert_eq!(session.state(), CallerMmsDiscoveryState::Names);
            if case == 0 {
                let before = session.usage();
                assert!(matches!(
                    session.queue_next::<Infallible>(3, 1),
                    Err(TypedMmsClientError::Runner(
                        BorrowedMmsRunnerError::Service(
                            openiec61850_mms::services::ServiceError::ResourceLimitExceeded {
                                resource: "batch name pages",
                                limit: 1,
                            }
                        )
                    ))
                ));
                assert_eq!(session.pending_id(), None);
                assert_eq!(session.usage(), before);
                assert_eq!(drain_acse(session.acse_mut(), 1).bytes, [] as [u8; 0]);
                session.cancel::<Infallible>().unwrap();
                continue;
            }
            session.queue_next::<Infallible>(3, 1).unwrap();
            session
                .queue_other::<Infallible>(
                    8,
                    if case == 8 { 2 } else { 80 },
                    BorrowedMmsRequest::Identify,
                    VariableAccessLimits::default(),
                )
                .unwrap();
            drop(drain_acse(session.acse_mut(), 1));
            assert!(session.cancel_other::<Infallible>(3).is_err());
            if case == 8 {
                name_reply(&mut session, &mut right, 3, &[b"a"], false);
                session.accept_response::<Infallible>(1).unwrap();
                session.queue_next::<Infallible>(4, 1).unwrap();
                drop(drain_acse(session.acse_mut(), 1));
                let before = session.usage();
                let mut expired = [0];
                assert_eq!(
                    session.expire_into::<Infallible>(2, &mut expired).unwrap(),
                    1
                );
                assert_eq!(expired, [8]);
                schema_reply(
                    &mut session,
                    &mut right,
                    8,
                    &BorrowedTypeDescription::Boolean,
                );
                assert!(session.accept_response::<Infallible>(2).is_err());
                assert!(matches!(
                    session.accept_other_response::<Infallible>(2, MmsResponseLimits::default()),
                    Err(TypedMmsClientError::UnknownInvokeId(8))
                ));
                assert_eq!(session.pending_id(), Some(4));
                assert_eq!(session.usage(), before);
                session.discard_pending_pdu();
                schema_reply(
                    &mut session,
                    &mut right,
                    4,
                    &BorrowedTypeDescription::Boolean,
                );
                session.accept_response::<Infallible>(2).unwrap();
                assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
                assert_eq!(session.usage().completed_scopes, 2);
                continue;
            }
            if case == 7 {
                name_reply(&mut session, &mut right, 3, &[b"a"], false);
                session.accept_response::<Infallible>(1).unwrap();
                let before = session.usage();
                assert!(matches!(
                    session.queue_next::<Infallible>(4, 1),
                    Err(TypedMmsClientError::Runner(
                        BorrowedMmsRunnerError::Service(
                            openiec61850_mms::services::ServiceError::ResourceLimitExceeded {
                                resource: "batch attributes bytes",
                                ..
                            }
                        )
                    ))
                ));
                assert_eq!(session.pending_id(), None);
                assert_eq!(session.usage(), before);
                assert_eq!(drain_acse(session.acse_mut(), 1).bytes, [] as [u8; 0]);
                assert_eq!(session.pending_operation(8), Some(MmsOperation::Identify));
                session.cancel::<Infallible>().unwrap();
                continue;
            }
            if case <= 3 {
                name_reply(&mut session, &mut right, 3, &[b"a"], false);
                assert!(
                    session
                        .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
                        .is_err()
                );
                if case == 3 {
                    session.accept_response::<Infallible>(1).unwrap();
                    session.queue_next::<Infallible>(4, 1).unwrap();
                    drop(drain_acse(session.acse_mut(), 1));
                    schema_reply(
                        &mut session,
                        &mut right,
                        4,
                        &BorrowedTypeDescription::Boolean,
                    );
                }
                let before = session.usage();
                assert!(matches!(
                    session.accept_response::<Infallible>(1),
                    Err(TypedMmsClientError::Runner(
                        BorrowedMmsRunnerError::Service(
                            openiec61850_mms::services::ServiceError::ResourceLimitExceeded { .. }
                        )
                    ))
                ));
                assert_eq!(session.usage(), before);
                assert_eq!(session.pending_id(), Some(if case == 3 { 4 } else { 3 }));
                session.cancel::<Infallible>().unwrap();
            } else if case == 4 {
                let len = encode_confirmed_error_into(
                    ConfirmedErrorPdu {
                        invoke_id: 3,
                        modifier_position: None,
                        service_error: openiec61850_mms::error_pdu::ServiceError {
                            error_class: ErrorClass { class: 7, value: 2 },
                            additional_code: Some(23),
                            additional_description: Some(b"denied"),
                            service_specific_information: None,
                        },
                    },
                    ErrorPduLimits::default(),
                    &mut scratch,
                )
                .unwrap();
                response(&mut session, &mut right, &scratch[..len]);
                let result = session.accept_response::<Infallible>(1).unwrap();
                assert_eq!(result.scope_index, Some(1));
                let Some(BorrowedMmsNegative::Service(error)) = result.negative else {
                    panic!("exact negative")
                };
                assert_eq!(
                    error.service_error.additional_description,
                    Some(b"denied".as_slice())
                );
                assert_eq!(error.service_error.additional_code, Some(23));
            } else if case == 5 {
                assert!(session.expire_into::<Infallible>(50, &mut []).is_err());
                assert_eq!(session.usage().completed_scopes, 1);
                assert_eq!(session.pending_id(), Some(3));
                let mut expired = [0; 1];
                assert_eq!(
                    session.expire_into::<Infallible>(50, &mut expired).unwrap(),
                    1
                );
                assert_eq!(expired, [3]);
            }
            assert_eq!(session.pending_operation(8), Some(MmsOperation::Identify));
            if case != 6 {
                assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
                assert_eq!(session.usage(), CallerMmsDiscoveryBatchUsage::default());
            }
            drop(session);
            assert_eq!(batch.state(), CallerMmsDiscoveryState::Cancelled);
            assert!(batch.variable(0, 0).is_err());
            assert_eq!(batch.variable_count(0), None);
            assert!(client.bind_discovery_batch(&mut batch, 1).is_err());
            if case == 6 {
                client.cancel::<Infallible>(3).unwrap();
            }
            client.cancel::<Infallible>(8).unwrap();
        }
        for plan in &plans {
            assert_eq!(plan.state(), CallerMmsDiscoveryState::Cancelled);
            assert!(plan.variable(0).is_err());
            assert_eq!(plan.usage(), CallerMmsDiscoveryUsage::default());
        }
    }
}
#[path = "discovery_batch/refresh.rs"]
mod refresh;
#[path = "discovery_batch/runtime.rs"]
mod runtime;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "cross-scope name comparisons and empty scope completion use fragmented original-association replies"
)]
fn aggregate_comparisons_are_atomic_and_empty_final_scope_completes() {
    for empty in [false, true] {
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
        let mut plans = [
            CallerMmsDiscoveryPlan::new(
                names(ObjectScope::DomainSpecific(b"LD0"), slots0, names0),
                &mut schemas0,
                limits(),
            )
            .unwrap(),
            CallerMmsDiscoveryPlan::new(
                names(ObjectScope::DomainSpecific(b"LD1"), slots1, names1),
                &mut schemas1,
                limits(),
            )
            .unwrap(),
        ];

        let mut batch = CallerMmsDiscoveryBatch::new(
            &mut plans,
            50,
            CallerMmsDiscoveryBatchLimits {
                max_name_comparisons: 1,
                ..CallerMmsDiscoveryBatchLimits::default()
            },
        )
        .unwrap();
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let mut client = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(127),
        )
        .unwrap();
        let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
        for request in [
            BorrowedMmsRequest::GetNameList(GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::VmdSpecific,
                continue_after: None,
            }),
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name: ObjectName::VmdSpecific(b"x"),
                limits: TypeLimits::default(),
            },
            BorrowedMmsRequest::Raw(ConfirmedService {
                tag_number: 1,
                constructed: true,
                contents: &[],
            }),
            BorrowedMmsRequest::Raw(ConfirmedService {
                tag_number: 6,
                constructed: true,
                contents: &[],
            }),
        ] {
            assert!(
                session
                    .queue_other_fresh::<Infallible>(80, request, VariableAccessLimits::default())
                    .is_err()
            );
        }
        assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 127);
        drop(drain_acse(session.acse_mut(), 1));
        name_reply(&mut session, &mut right, 127, &[b"z", b"a"], false);
        session.accept_response::<Infallible>(1).unwrap();
        for (id, item) in [(128, b"z".as_slice()), (129, b"a".as_slice())] {
            assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), id);
            let mut wire = drain_acse(session.acse_mut(), 1);
            let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire) else {
                panic!("metadata")
            };
            assert_eq!(
                decode_request(bytes, TypeLimits::default()).unwrap().1,
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: item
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
        assert_eq!(session.usage().discovery.names.name_comparisons, 1);
        assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 130);
        drop(drain_acse(session.acse_mut(), 1));
        name_reply(
            &mut session,
            &mut right,
            130,
            if empty { &[] } else { &[b"a", b"a"] },
            false,
        );
        if empty {
            session.accept_response::<Infallible>(1).unwrap();
            assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
            assert_eq!(session.scope_index(), None);
            assert_eq!(session.usage().completed_scopes, 2);
            assert_eq!(session.usage().discovery.names.identifiers, 2);
            assert_eq!(session.usage().discovery.names.pages, 2);
            assert!(session.queue_next_fresh::<Infallible>(1).is_err());
            drop(session);
            assert_eq!(batch.variable_count(0), Some(2));
            assert_eq!(batch.variable_count(1), Some(0));
            assert!(batch.variable(1, 0).is_err());
            assert_eq!(
                batch.variable(0, 0).unwrap().name,
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"z"
                }
            );
        } else {
            let before = session.usage();
            assert!(matches!(
                session.accept_response::<Infallible>(1),
                Err(TypedMmsClientError::Runner(
                    BorrowedMmsRunnerError::Service(
                        openiec61850_mms::services::ServiceError::ResourceLimitExceeded {
                            resource: "batch name comparisons",
                            limit: 1,
                        }
                    )
                ))
            ));
            assert_eq!(session.pending_id(), Some(130));
            assert_eq!(session.usage(), before);
            session.discard_pending_pdu();
            name_reply(&mut session, &mut right, 131, &[], false);
            assert!(session.accept_response::<Infallible>(1).is_err());
            assert_eq!(session.pending_id(), Some(130));
            session.discard_pending_pdu();
            name_reply(&mut session, &mut right, 130, &[], false);
            session.accept_response::<Infallible>(1).unwrap();
            assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "completed earlier scope must survive refusal and disappear on terminal whole-association shutdown"
)]
fn shutdown_refusal_preserves_completed_scope_and_terminal_shutdown_discards_it() {
    for automatic in [false, true] {
        for conclude in [false, true] {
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
            let scan0 = names(
                if automatic {
                    ObjectScope::VmdSpecific
                } else {
                    ObjectScope::DomainSpecific(b"LD0")
                },
                slots0,
                names0,
            );
            let scan1 = names(
                if automatic {
                    ObjectScope::VmdSpecific
                } else {
                    ObjectScope::DomainSpecific(b"LD1")
                },
                slots1,
                names1,
            );
            let mut plans = [
                if automatic {
                    CallerMmsDiscoveryPlan::new_domain(scan0, &mut schemas0, domain0, limits())
                } else {
                    CallerMmsDiscoveryPlan::new(scan0, &mut schemas0, limits())
                }
                .unwrap(),
                if automatic {
                    CallerMmsDiscoveryPlan::new_domain(scan1, &mut schemas1, domain1, limits())
                } else {
                    CallerMmsDiscoveryPlan::new(scan1, &mut schemas1, limits())
                }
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
                let mut batch = if automatic {
                    CallerMmsDiscoveryBatch::discover_domains(
                        catalog,
                        &mut plans,
                        CallerMmsDiscoveryBatchLimits::default(),
                    )
                } else {
                    CallerMmsDiscoveryBatch::new(
                        &mut plans,
                        50,
                        CallerMmsDiscoveryBatchLimits::default(),
                    )
                }
                .unwrap();
                let mut operations = [MmsOperationSlot::EMPTY; 1];
                let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
                let mut session = client.bind_discovery_batch(&mut batch, 1).unwrap();
                if automatic {
                    session.queue_next::<Infallible>(10, 1).unwrap();
                    drop(drain_acse(session.acse_mut(), 1));
                    name_reply(&mut session, &mut right, 10, &[b"LD0", b"LD1"], false);
                    session.accept_response::<Infallible>(1).unwrap();
                    assert!(!session.discovering_domains());
                }
                session.queue_next::<Infallible>(1, 1).unwrap();
                drop(drain_acse(session.acse_mut(), 1));
                name_reply(&mut session, &mut right, 1, &[b"a"], false);
                session.accept_response::<Infallible>(1).unwrap();
                session.queue_next::<Infallible>(2, 1).unwrap();
                drop(drain_acse(session.acse_mut(), 1));
                schema_reply(
                    &mut session,
                    &mut right,
                    2,
                    &BorrowedTypeDescription::Boolean,
                );
                session.accept_response::<Infallible>(1).unwrap();
                exercise_bound_shutdown!(
                    session,
                    right,
                    event,
                    conclude,
                    {
                        assert_eq!(session.usage().completed_scopes, 1);
                        assert_eq!(session.state(), CallerMmsDiscoveryState::Names);
                    },
                    {
                        assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
                        assert_eq!(session.usage(), CallerMmsDiscoveryBatchUsage::default());
                    }
                );
                assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
                drop(session);
                assert!(batch.variable(0, 0).is_err());
            }
            for plan in &plans {
                assert_eq!(plan.state(), CallerMmsDiscoveryState::Cancelled);
                assert!(plan.variable(0).is_err());
            }
            if automatic {
                assert_eq!(&domain_bytes[0][..3], b"LD0");
                assert_eq!(&domain_bytes[1][..3], b"LD1");
            }
        }
    }
}

#[path = "discovery_batch/domains.rs"]
mod domains;
