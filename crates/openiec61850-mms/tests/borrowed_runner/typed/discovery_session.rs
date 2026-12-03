//! Caller-owned original-association whole variable/schema observation.
use super::*;
use openiec61850_mms::variable_access::type_description::*;
fn event<'a>(
    session: &'a mut CallerMmsDiscoverySession<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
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
    session: &mut CallerMmsDiscoverySession<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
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
    session: &mut CallerMmsDiscoverySession<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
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
    session: &mut CallerMmsDiscoverySession<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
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
    reason = "one original association checks both phases, exact scopes, fresh IDs, independent routing and retained schema lifetime"
)]
fn full_scoped_names_and_schemas_survive_receive_overwrite_and_client_drop() {
    for scope in [
        ObjectScope::VmdSpecific,
        ObjectScope::DomainSpecific(b"LD0"),
        ObjectScope::AssociationSpecific,
    ] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut name_slots = [CallerNameListSlot::EMPTY; 2];
        let mut name_bytes = [0x55; 8];
        let mut schema_bytes = [[0x55; 128]; 2];
        let mut schemas = schema_bytes
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let mut plan = CallerMmsDiscoveryPlan::new(
            names(scope, &mut name_slots, &mut name_bytes),
            &mut schemas,
            limits(),
        )
        .unwrap();
        assert!(plan.variable(0).is_err());
        {
            let mut operations = [MmsOperationSlot::EMPTY; 2];
            let mut client = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(17),
            )
            .unwrap();
            let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
            for (id, list, more) in [(17, b"z".as_slice(), true), (18, b"a".as_slice(), false)] {
                assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), id);
                let mut wire = drain_acse(session.acse_mut(), 1);
                let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire)
                else {
                    panic!("names request")
                };
                let (_, query) = decode_get_name_list_request(bytes).unwrap();
                assert_eq!(query.object_scope, scope);
                assert_eq!(
                    query.continue_after,
                    if id == 17 {
                        None
                    } else {
                        Some(b"z".as_slice())
                    }
                );
                name_reply(&mut session, &mut right, id, &[list], more);
                session.accept_response::<Infallible>(1).unwrap();
            }
            assert_eq!(session.state(), CallerMmsDiscoveryState::Attributes);
            assert_eq!(session.queue_next_fresh::<Infallible>(2).unwrap(), 19);
            let mut wire = drain_acse(session.acse_mut(), 1);
            let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire) else {
                panic!("schema request")
            };
            let (_, name) = decode_request(bytes, TypeLimits::default()).unwrap();
            let expected = match scope {
                ObjectScope::VmdSpecific => ObjectName::VmdSpecific(b"z"),
                ObjectScope::DomainSpecific(domain) => ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: b"z",
                },
                ObjectScope::AssociationSpecific => ObjectName::AssociationSpecific(b"z"),
            };
            assert_eq!(name, expected);
            assert_eq!(
                session
                    .queue_other_fresh::<Infallible>(
                        80,
                        BorrowedMmsRequest::Status(false),
                        VariableAccessLimits::default()
                    )
                    .unwrap(),
                20
            );
            drop(drain_acse(session.acse_mut(), 1));
            let mut out = [0; 128];
            let len = super::service_response(20, MmsOperation::Status, &mut out);
            response(&mut session, &mut right, &out[..len]);
            assert!(session.accept_response::<Infallible>(2).is_err());
            assert_eq!(session.pending_count(), 2);
            session
                .accept_other_response::<Infallible>(2, MmsResponseLimits::default())
                .unwrap();
            assert_eq!(session.pending_id(), Some(19));
            schema_reply(
                &mut session,
                &mut right,
                19,
                &BorrowedTypeDescription::Integer(16),
            );
            assert!(
                session
                    .accept_other_response::<Infallible>(2, MmsResponseLimits::default())
                    .is_err()
            );
            session.accept_response::<Infallible>(2).unwrap();
            assert_eq!(session.usage().attributes, 1);
            assert_eq!(session.queue_next_fresh::<Infallible>(3).unwrap(), 21);
            let mut wire = drain_acse(session.acse_mut(), 1);
            let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire) else {
                panic!("schema request")
            };
            let (_, name) = decode_request(bytes, TypeLimits::default()).unwrap();
            assert_eq!(
                name,
                match scope {
                    ObjectScope::VmdSpecific => ObjectName::VmdSpecific(b"a"),
                    ObjectScope::DomainSpecific(domain) => ObjectName::DomainSpecific {
                        domain_id: domain,
                        item_id: b"a"
                    },
                    ObjectScope::AssociationSpecific => ObjectName::AssociationSpecific(b"a"),
                }
            );
            schema_reply(
                &mut session,
                &mut right,
                21,
                &BorrowedTypeDescription::Boolean,
            );
            session.accept_response::<Infallible>(3).unwrap();
            assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
            assert_eq!(session.pending_count(), 0);
            assert!(session.queue_next_fresh::<Infallible>(4).is_err());
        }
        assert_eq!(plan.state(), CallerMmsDiscoveryState::Complete);
        assert_eq!(plan.usage().attributes, 2);
        assert_eq!(
            plan.variable(0).unwrap().attributes.description.node(),
            BorrowedTypeDescription::Integer(16)
        );
        assert_eq!(
            plan.variable(1).unwrap().attributes.description.node(),
            BorrowedTypeDescription::Boolean
        );
        assert!(plan.variable(2).is_err());
    }
}
#[test]
fn schema_quota_and_wrong_id_replies_preserve_storage_and_pending_operation() {
    for aggregate in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut name_slots = [CallerNameListSlot::EMPTY; 2];
        let mut name_bytes = [0x55; 8];
        let mut schema_bytes = [[0x55; 128]; 2];
        let mut schemas = schema_bytes
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let policy = if aggregate {
            CallerMmsDiscoveryLimits {
                max_total_attribute_bytes: 1,
                ..limits()
            }
        } else {
            CallerMmsDiscoveryLimits {
                max_attribute_bytes: 1,
                ..limits()
            }
        };
        {
            let mut plan = CallerMmsDiscoveryPlan::new(
                names(ObjectScope::VmdSpecific, &mut name_slots, &mut name_bytes),
                &mut schemas,
                policy,
            )
            .unwrap();
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
            let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
            session.queue_next::<Infallible>(1, 1).unwrap();
            let mut wire = drain_acse(session.acse_mut(), 1);
            assert!(matches!(
                super::super::event(&mut right, &mut wire),
                BorrowedMmsEvent::Data(_)
            ));
            name_reply(&mut session, &mut right, 1, &[b"a"], false);
            session.accept_response::<Infallible>(1).unwrap();
            session.queue_next::<Infallible>(2, 2).unwrap();
            drop(drain_acse(session.acse_mut(), 1));
            schema_reply(
                &mut session,
                &mut right,
                3,
                &BorrowedTypeDescription::Boolean,
            );
            assert!(session.accept_response::<Infallible>(2).is_err());
            assert_eq!(session.pending_id(), Some(2));
            session.discard_pending_pdu();
            schema_reply(
                &mut session,
                &mut right,
                2,
                &BorrowedTypeDescription::Boolean,
            );
            assert!(session.accept_response::<Infallible>(2).is_err());
            assert_eq!(session.pending_id(), Some(2));
            assert_eq!(session.pending_count(), 1);
            assert_eq!(session.usage().attributes, 0);
            session.cancel::<Infallible>().unwrap();
            assert_eq!(session.pending_count(), 0);
            drop(session);
            assert_eq!(plan.state(), CallerMmsDiscoveryState::Cancelled);
            assert!(plan.variable(0).is_err());
        }
        assert!(schema_bytes.iter().flatten().all(|byte| *byte == 0x55));
    }
}
#[test]
fn partial_schema_is_discarded_by_drop_and_outstanding_id_stays_explicit() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut name_slots = [CallerNameListSlot::EMPTY; 2];
    let mut name_bytes = [0x55; 8];
    let mut schema_bytes = [[0x55; 128]; 2];
    let mut schemas = schema_bytes
        .each_mut()
        .map(|bytes| CallerMmsSchemaSlot::new(bytes));
    let mut plan = CallerMmsDiscoveryPlan::new(
        names(ObjectScope::VmdSpecific, &mut name_slots, &mut name_bytes),
        &mut schemas,
        limits(),
    )
    .unwrap();
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    name_reply(&mut session, &mut right, 1, &[b"a", b"b"], false);
    session.accept_response::<Infallible>(1).unwrap();
    session.queue_next::<Infallible>(2, 2).unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    schema_reply(
        &mut session,
        &mut right,
        2,
        &BorrowedTypeDescription::Integer(16),
    );
    session.accept_response::<Infallible>(2).unwrap();
    assert_eq!(session.usage().attributes, 1);
    session.queue_next::<Infallible>(3, 3).unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    drop(session);
    assert_eq!(plan.state(), CallerMmsDiscoveryState::Cancelled);
    assert_eq!(plan.usage(), CallerMmsDiscoveryUsage::default());
    assert!(plan.variable(0).is_err());
    assert_eq!(
        client.pending_operation(3),
        Some(MmsOperation::GetVariableAccessAttributes)
    );
    client.cancel::<Infallible>(3).unwrap();
    assert!(client.bind_discovery_plan(&mut plan, 4).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one partial-schema fixture verifies atomic expiry, negative replies and aggregate rejection without retiring independent services"
)]
fn original_deadline_negative_and_aggregate_failure_keep_independent_services() {
    for case in 0..3 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut name_slots = [CallerNameListSlot::EMPTY; 2];
        let mut name_bytes = [0x55; 8];
        let mut schema_bytes = [[0x55; 128]; 2];
        let mut schemas = schema_bytes
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let mut trial = [0; 128];
        let first = encode_response_into(
            2,
            BorrowedVariableAttributes {
                deletable: false,
                description: BorrowedType::from_node(&BorrowedTypeDescription::Integer(16)),
            },
            TypeLimits::default(),
            &mut trial,
        )
        .unwrap();
        let policy = CallerMmsDiscoveryLimits {
            max_total_attribute_bytes: if case == 2 { first } else { 256 },
            ..limits()
        };
        let mut plan = CallerMmsDiscoveryPlan::new(
            names(ObjectScope::VmdSpecific, &mut name_slots, &mut name_bytes),
            &mut schemas,
            policy,
        )
        .unwrap();
        let mut operations = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
        let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
        session.queue_next::<Infallible>(1, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        name_reply(&mut session, &mut right, 1, &[b"a", b"b"], false);
        session.accept_response::<Infallible>(1).unwrap();
        session.queue_next::<Infallible>(2, 2).unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        schema_reply(
            &mut session,
            &mut right,
            2,
            &BorrowedTypeDescription::Integer(16),
        );
        session.accept_response::<Infallible>(2).unwrap();
        session.queue_next::<Infallible>(3, 3).unwrap();
        session
            .queue_other::<Infallible>(
                4,
                80,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        if case == 0 {
            assert!(session.accept_response::<Infallible>(50).is_err());
            assert!(session.expire_into::<Infallible>(50, &mut []).is_err());
            assert_eq!(session.pending_count(), 2);
            assert_eq!(session.usage().attributes, 1);
            let mut expired = [0; 1];
            assert_eq!(
                session.expire_into::<Infallible>(50, &mut expired).unwrap(),
                1
            );
            assert_eq!(expired, [3]);
        } else if case == 1 {
            let mut output = [0; 128];
            let len = encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 3,
                    modifier_position: None,
                    service_error: openiec61850_mms::error_pdu::ServiceError {
                        error_class: ErrorClass { class: 7, value: 2 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut output,
            )
            .unwrap();
            response(&mut session, &mut right, &output[..len]);
            assert!(matches!(
                session.accept_response::<Infallible>(3).unwrap().value,
                BorrowedMmsResponseValue::Negative(_)
            ));
        } else {
            schema_reply(
                &mut session,
                &mut right,
                3,
                &BorrowedTypeDescription::Boolean,
            );
            assert!(session.accept_response::<Infallible>(3).is_err());
            assert_eq!(session.pending_id(), Some(3));
            assert_eq!(session.usage().attributes, 1);
            assert_eq!(session.usage().attribute_bytes, first);
            session.cancel::<Infallible>().unwrap();
        }
        assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
        assert_eq!(session.pending_operation(4), Some(MmsOperation::Identify));
        session.cancel_other::<Infallible>(4).unwrap();
        assert_eq!(session.pending_count(), 0);
        drop(session);
        assert!(plan.variable(0).is_err());
        assert_eq!(plan.usage(), CallerMmsDiscoveryUsage::default());
    }
}
#[test]
fn shutdown_refusal_preserves_partial_schemas_and_terminal_shutdown_discards_them() {
    for conclude in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut name_slots = [CallerNameListSlot::EMPTY; 2];
        let mut name_bytes = [0x55; 8];
        let mut schema_bytes = [[0x55; 128]; 2];
        let mut schemas = schema_bytes
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let mut plan = CallerMmsDiscoveryPlan::new(
            names(ObjectScope::VmdSpecific, &mut name_slots, &mut name_bytes),
            &mut schemas,
            limits(),
        )
        .unwrap();
        let mut operations = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
        let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
        session.queue_next::<Infallible>(1, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        name_reply(&mut session, &mut right, 1, &[b"a", b"b"], false);
        session.accept_response::<Infallible>(1).unwrap();
        session.queue_next::<Infallible>(2, 2).unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        schema_reply(
            &mut session,
            &mut right,
            2,
            &BorrowedTypeDescription::Integer(16),
        );
        session.accept_response::<Infallible>(2).unwrap();
        exercise_bound_shutdown!(
            session,
            right,
            event,
            conclude,
            {
                assert_eq!(session.state(), CallerMmsDiscoveryState::Attributes);
                assert_eq!(session.usage().attributes, 1);
            },
            {
                assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
                assert_eq!(session.usage().attributes, 0);
            }
        );
        assert_eq!(session.state(), CallerMmsDiscoveryState::Cancelled);
    }
}
#[test]
fn empty_directory_completes_without_metadata_and_late_deadline_does_not_discard_result() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut name_slots = [CallerNameListSlot::EMPTY; 2];
    let mut name_bytes = [0x55; 8];
    let mut schema_bytes = [[0x55; 128]; 2];
    let mut schemas = schema_bytes
        .each_mut()
        .map(|bytes| CallerMmsSchemaSlot::new(bytes));
    let mut plan = CallerMmsDiscoveryPlan::new(
        names(ObjectScope::VmdSpecific, &mut name_slots, &mut name_bytes),
        &mut schemas,
        limits(),
    )
    .unwrap();
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    name_reply(&mut session, &mut right, 1, &[], false);
    session.accept_response::<Infallible>(1).unwrap();
    assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
    assert_eq!(session.expire_into::<Infallible>(50, &mut []).unwrap(), 0);
    drop(session);
    assert_eq!(plan.state(), CallerMmsDiscoveryState::Complete);
    assert_eq!(plan.usage().attributes, 0);
    assert!(plan.variable(0).is_err());
}

#[test]
fn lower_admission_and_malformed_metadata_preserve_fresh_id_and_plan() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut name_slots = [CallerNameListSlot::EMPTY; 2];
    let mut name_bytes = [0x55; 8];
    let mut schema_bytes = [[0x55; 128]; 2];
    let mut schemas = schema_bytes
        .each_mut()
        .map(|bytes| CallerMmsSchemaSlot::new(bytes));
    let mut plan = CallerMmsDiscoveryPlan::new(
        names(ObjectScope::VmdSpecific, &mut name_slots, &mut name_bytes),
        &mut schemas,
        limits(),
    )
    .unwrap();
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(17),
    )
    .unwrap();
    let mut session = client.bind_discovery_plan(&mut plan, 1).unwrap();
    assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 17);
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    name_reply(&mut session, &mut right, 17, &[b"a"], false);
    session.accept_response::<Infallible>(1).unwrap();
    assert!(
        session
            .queue_other::<Infallible>(
                30,
                80,
                BorrowedMmsRequest::GetVariableAccessAttributes {
                    name: ObjectName::VmdSpecific(b"other"),
                    limits: TypeLimits::default()
                },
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
                    tag_number: 6,
                    constructed: true,
                    contents: &[]
                }),
                VariableAccessLimits::default()
            )
            .is_err()
    );
    while session
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    assert!(session.queue_next_fresh::<Infallible>(2).is_err());
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.pending_count(), 0);
    assert_eq!(session.usage().attributes, 0);
    drop(drain_acse(session.acse_mut(), 1));
    assert_eq!(session.queue_next_fresh::<Infallible>(2).unwrap(), 18);
    drop(drain_acse(session.acse_mut(), 1));
    response(&mut session, &mut right, &[0xa1, 0]);
    assert!(session.accept_response::<Infallible>(2).is_err());
    assert_eq!(session.pending_id(), Some(18));
    session.discard_pending_pdu();
    schema_reply(
        &mut session,
        &mut right,
        18,
        &BorrowedTypeDescription::Boolean,
    );
    session.accept_response::<Infallible>(2).unwrap();
    assert_eq!(session.state(), CallerMmsDiscoveryState::Complete);
}
#[path = "discovery_session/refresh.rs"]
mod refresh;
#[path = "discovery_session/runtime.rs"]
mod runtime;
