// Named-list AlternateAccess execution; parent module's PROVISIONAL baseline applies.
use super::*;

fn define(model: &mut FixedMmsModel, name: ObjectName<'_>, access: AlternateAccess<'_>) {
    let mut bytes = Vec::new();
    encode_define_named_variable_list_request_with_access(
        1,
        &NamedVariableListWithAccess {
            name,
            variables: vec![VariableSpecification {
                name: super::name(b"LLN0$MX$A$instMag"),
                alternate_access: Some(access),
            }],
        },
        &mut bytes,
    )
    .unwrap();
    model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
}

fn read(model: &mut FixedMmsModel, list: ObjectName<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_read_request_with_limits(
        2,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::VariableListName(list),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    model
        .dispatch_association(&bytes, subject().association)
        .unwrap()
}

#[test]
fn named_index_range_and_all_elements_write_only_selected_values() {
    for (access, before, replacement, after) in [
        (
            AlternateAccess::Index(1),
            Data::Integer(2),
            Data::Integer(9),
            vec![Data::Integer(1), Data::Integer(9), Data::Integer(3)],
        ),
        (
            AlternateAccess::IndexRange {
                low_index: 0,
                number_of_elements: 2,
            },
            Data::Array(vec![Data::Integer(1), Data::Integer(2)]),
            Data::Array(vec![Data::Integer(8), Data::Integer(9)]),
            vec![Data::Integer(8), Data::Integer(9), Data::Integer(3)],
        ),
        (
            AlternateAccess::AllElements,
            Data::Array(vec![Data::Integer(1), Data::Integer(2), Data::Integer(3)]),
            Data::Array(vec![Data::Integer(9), Data::Integer(8), Data::Integer(7)]),
            vec![Data::Integer(9), Data::Integer(8), Data::Integer(7)],
        ),
    ] {
        let mut model = array_model();
        let list = ObjectName::AssociationSpecific(b"selected");
        define(&mut model, list, access);
        let response = read(&mut model, list);
        assert_eq!(
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .unwrap()
                .1
                .results,
            [AccessResult::Success(before)]
        );
        let mut request = Vec::new();
        encode_write_request_with_limits(
            3,
            &WriteRequest {
                variables: VariableAccess::VariableListName(list),
                values: vec![replacement.clone()],
            },
            VariableAccessLimits::default(),
            &mut request,
        )
        .unwrap();
        let denied = model
            .dispatch_authorized(&request, subject(), &crate::authorization::DenyAll)
            .unwrap();
        let error = openiec61850_mms::error_pdu::decode_confirmed_error(&denied).unwrap();
        assert_eq!(error.invoke_id, 3);
        assert_eq!(
            (
                error.service_error.error_class.class,
                error.service_error.error_class.value
            ),
            (7, 3)
        );
        assert_eq!(read(&mut model, list), response);
        let written = model
            .dispatch_association(&request, subject().association)
            .unwrap();
        assert_eq!(
            decode_write_response_with_limits(&written, VariableAccessLimits::default())
                .unwrap()
                .1,
            [WriteResult::Success]
        );
        assert_eq!(
            decode_data(&model.variables[0].encoded_value).unwrap(),
            Data::Array(after)
        );
        let response = read(&mut model, list);
        assert_eq!(
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .unwrap()
                .1
                .results,
            [AccessResult::Success(replacement)]
        );
    }
}

#[test]
fn component_path_names_survive_request_buffer_and_select_nested_values() {
    let mut model = array_model();

    model.variables[0].encoded_value.clear();
    encode_data(
        &Data::Array(vec![Data::Structure(vec![Data::Integer(3)])]),
        &mut model.variables[0].encoded_value,
    )
    .unwrap();
    model.component_schemas[0] = vec![ComponentSchema {
        name: b"value".to_vec(),
        children: vec![],
    }];
    let list = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"selected",
    };
    {
        let component = b"value".to_vec();
        define(
            &mut model,
            list,
            AlternateAccess::Path(vec![
                AlternateAccessStep::Index(0),
                AlternateAccessStep::Component(&component),
            ]),
        );
    }
    let response = read(&mut model, list);
    assert_eq!(
        decode_read_response_with_limits(&response, VariableAccessLimits::default())
            .unwrap()
            .1
            .results,
        [AccessResult::Success(Data::Integer(3))]
    );
    let mut bytes = Vec::new();
    encode_get_named_variable_list_attributes_request(4, list, &mut bytes).unwrap();
    let response = model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
    assert_eq!(
        decode_get_named_variable_list_attributes_response_with_access(&response)
            .unwrap()
            .1
            .variables[0]
            .alternate_access,
        Some(AlternateAccess::Path(vec![
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"value")
        ]))
    );
    bytes.clear();
    encode_write_request_with_limits(
        5,
        &WriteRequest {
            variables: VariableAccess::VariableListName(list),
            values: vec![Data::Integer(8)],
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
    assert_eq!(
        decode_data(&model.variables[0].encoded_value).unwrap(),
        Data::Array(vec![Data::Structure(vec![Data::Integer(8)])])
    );
}

#[test]
fn named_write_count_mismatch_is_atomic() {
    let mut model = array_model();
    let list = ObjectName::AssociationSpecific(b"selected");
    define(&mut model, list, AlternateAccess::Index(1));
    let initial = model.variables[0].encoded_value.clone();
    for values in [vec![], vec![Data::Integer(8), Data::Integer(9)]] {
        let mut bytes = Vec::new();
        encode_write_request_with_limits(
            3,
            &WriteRequest {
                variables: VariableAccess::VariableListName(list),
                values,
            },
            VariableAccessLimits::default(),
            &mut bytes,
        )
        .unwrap();
        assert!(matches!(
            model.dispatch_association(&bytes, subject().association),
            Err(FixedModelError::VariableAccess(
                VariableAccessError::WriteCountMismatch { .. }
            ))
        ));
        assert_eq!(model.variables[0].encoded_value, initial);
    }
}

#[test]
fn named_branches_are_preserved_but_execution_fails_without_mutation() {
    use openiec61850_mms::variable_access::AlternateAccessBranch;
    let mut model = array_model();
    let list = ObjectName::AssociationSpecific(b"branches");
    let selection = AlternateAccess::Branches(vec![AlternateAccessBranch::Named {
        component_name: b"chosen",
        path: vec![AlternateAccessStep::Index(0)],
    }]);
    define(&mut model, list, selection.clone());
    let mut bytes = Vec::new();
    encode_get_named_variable_list_attributes_request(4, list, &mut bytes).unwrap();
    let response = model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
    assert_eq!(
        decode_get_named_variable_list_attributes_response_with_access(&response)
            .unwrap()
            .1
            .variables[0]
            .alternate_access,
        Some(selection)
    );
    let response = read(&mut model, list);
    assert_eq!(
        decode_read_response_with_limits(&response, VariableAccessLimits::default())
            .unwrap()
            .1
            .results,
        [AccessResult::Failure(OBJECT_NON_EXISTENT)]
    );
    let initial = model.variables[0].encoded_value.clone();
    bytes.clear();
    encode_write_request_with_limits(
        5,
        &WriteRequest {
            variables: VariableAccess::VariableListName(list),
            values: vec![Data::Integer(9)],
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let response = model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
    assert_eq!(
        decode_write_response_with_limits(&response, VariableAccessLimits::default())
            .unwrap()
            .1,
        [WriteResult::Failure(TYPE_INCONSISTENT)]
    );
    assert_eq!(model.variables[0].encoded_value, initial);
}

#[test]
fn different_selections_of_one_variable_remain_distinct_list_members() {
    let mut model = array_model();
    let list = ObjectName::AssociationSpecific(b"ends");
    let mut bytes = Vec::new();
    encode_define_named_variable_list_request_with_access(
        1,
        &NamedVariableListWithAccess {
            name: list,
            variables: vec![
                array_specification(AlternateAccess::Index(0)),
                array_specification(AlternateAccess::Index(2)),
            ],
        },
        &mut bytes,
    )
    .unwrap();
    model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
    bytes.clear();
    encode_write_request_with_limits(
        2,
        &WriteRequest {
            variables: VariableAccess::VariableListName(list),
            values: vec![Data::Integer(8), Data::Integer(9)],
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let response = model
        .dispatch_association(&bytes, subject().association)
        .unwrap();
    assert_eq!(
        decode_write_response_with_limits(&response, VariableAccessLimits::default())
            .unwrap()
            .1,
        [WriteResult::Success, WriteResult::Success]
    );
    assert_eq!(
        decode_data(&model.variables[0].encoded_value).unwrap(),
        Data::Array(vec![Data::Integer(8), Data::Integer(2), Data::Integer(9)])
    );
}

#[test]
fn missing_and_other_owner_lists_return_correlated_errors_without_mutation() {
    struct Permit;
    impl crate::authorization::AuthorizationPolicy for Permit {
        fn authorize(
            &self,
            _: crate::authorization::AuthorizationRequest<'_>,
        ) -> crate::authorization::AuthorizationDecision {
            crate::authorization::AuthorizationDecision::Permit
        }
    }
    let mut model = array_model();
    let private = ObjectName::AssociationSpecific(b"private");
    define(&mut model, private, AlternateAccess::Index(1));
    let initial = model.variables[0].encoded_value.clone();
    let other = AuthorizationSubject {
        association: AssociationId(99),
        ..subject()
    };
    for list in [
        private,
        ObjectName::AssociationSpecific(b"missing"),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"missing",
        },
    ] {
        for service in [4, 5, 12] {
            let mut request = Vec::new();
            match service {
                4 => encode_read_request_with_limits(
                    81,
                    &ReadRequest {
                        specification_with_result: true,
                        variables: VariableAccess::VariableListName(list),
                    },
                    VariableAccessLimits::default(),
                    &mut request,
                )
                .unwrap(),
                5 => encode_write_request_with_limits(
                    81,
                    &WriteRequest {
                        variables: VariableAccess::VariableListName(list),
                        values: vec![Data::Integer(77)],
                    },
                    VariableAccessLimits::default(),
                    &mut request,
                )
                .unwrap(),
                _ => encode_get_named_variable_list_attributes_request(81, list, &mut request)
                    .unwrap(),
            }
            for authorized in [false, true] {
                let response = if authorized {
                    model.dispatch_authorized(&request, other, &Permit)
                } else {
                    model.dispatch_association(&request, other.association)
                }
                .unwrap();
                let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
                assert_eq!(error.invoke_id, 81);
                assert_eq!(error.service_error.error_class.class, 7);
                assert_eq!(error.service_error.error_class.value, 2);
                assert_eq!(model.variables[0].encoded_value, initial);
                // The owner's list remains usable after every negative completion.
                let response = read(&mut model, private);
                assert_eq!(
                    decode_read_response_with_limits(&response, VariableAccessLimits::default())
                        .unwrap()
                        .1
                        .results,
                    [AccessResult::Success(Data::Integer(2))]
                );
            }
        }
    }
}

#[test]
fn denied_named_list_management_and_identify_are_recoverable_and_preserve_objects() {
    let mut model = array_model();
    let list = ObjectName::AssociationSpecific(b"selected");
    define(&mut model, list, AlternateAccess::Index(1));
    let initial = model.variables[0].encoded_value.clone();
    for service in [2, 11, 12, 13] {
        let mut request = Vec::new();
        match service {
            2 => encode_identify_request(91, &mut request),
            11 => encode_define_named_variable_list_request_with_access(
                91,
                &NamedVariableListWithAccess {
                    name: ObjectName::AssociationSpecific(b"new"),
                    variables: vec![VariableSpecification {
                        name: super::name(b"LLN0$MX$A$instMag"),
                        alternate_access: None,
                    }],
                },
                &mut request,
            )
            .unwrap(),
            12 => {
                encode_get_named_variable_list_attributes_request(91, list, &mut request).unwrap();
            }
            _ => encode_delete_named_variable_list_request(
                91,
                &DeleteNamedVariableListRequest {
                    scope: DeleteScope::Specific,
                    names: vec![list],
                    domain: None,
                },
                &mut request,
            )
            .unwrap(),
        }
        let response = model
            .dispatch_authorized(&request, subject(), &DenyAll)
            .unwrap();
        let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
        assert_eq!(error.invoke_id, 91);
        assert_eq!(error.service_error.error_class.class, 7);
        assert_eq!(error.service_error.error_class.value, 3);
        assert_eq!(model.variables[0].encoded_value, initial);
        assert!(
            model
                .data_sets
                .resolve(subject().association, &object_reference(list).unwrap())
                .is_some()
        );
        assert!(
            model
                .data_sets
                .resolve(
                    subject().association,
                    &object_reference(ObjectName::AssociationSpecific(b"new")).unwrap()
                )
                .is_none()
        );
        let response = read(&mut model, list);
        assert_eq!(
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .unwrap()
                .1
                .results,
            [AccessResult::Success(Data::Integer(2))]
        );
        // Valid outer PDU, invalid service body: denial must not hide malformed input.
        let malformed = [0xa0, 0x06, 0x02, 0x01, 91, 0x80 | service, 0x01, 0x00];
        assert!(
            model
                .dispatch_authorized(&malformed, subject(), &DenyAll)
                .is_err()
        );
        assert_eq!(model.variables[0].encoded_value, initial);
    }
}

fn definition_request(id: u32, list: ObjectName<'_>, indices: &[u32]) -> Vec<u8> {
    let mut request = Vec::new();
    encode_define_named_variable_list_request_with_access(
        id,
        &NamedVariableListWithAccess {
            name: list,
            variables: indices
                .iter()
                .map(|index| VariableSpecification {
                    name: super::name(b"LLN0$MX$A$instMag"),
                    alternate_access: Some(AlternateAccess::Index(*index)),
                })
                .collect(),
        },
        &mut request,
    )
    .unwrap();
    request
}
fn assert_definition_error(response: &[u8], id: u32, class: u8, value: i64) {
    let pdu = openiec61850_mms::error_pdu::decode_confirmed_error(response).unwrap();
    assert_eq!(
        (
            pdu.invoke_id,
            pdu.service_error.error_class.class,
            pdu.service_error.error_class.value
        ),
        (id, class, value)
    );
}
#[test]
fn duplicate_definition_wins_over_full_owner_quota_and_preserves_original_members() {
    let mut model = array_model();
    model.data_sets = DataSetRegistry::new(DataSetLimits {
        max_dynamic_per_association: 1,
        ..DataSetLimits::default()
    })
    .unwrap();
    let retained = ObjectName::AssociationSpecific(b"retained");
    model
        .dispatch_association(
            &definition_request(1, retained, &[1]),
            subject().association,
        )
        .unwrap();
    let duplicate = model
        .dispatch_association(
            &definition_request(2, retained, &[0]),
            subject().association,
        )
        .unwrap();
    assert_definition_error(&duplicate, 2, 2, 5);
    let blocked = ObjectName::AssociationSpecific(b"blocked");
    let quota = model
        .dispatch_association(&definition_request(3, blocked, &[0]), subject().association)
        .unwrap();
    assert_definition_error(&quota, 3, 3, 4);
    assert_eq!(
        model.data_sets.dynamic_references(subject().association),
        vec!["$AA/retained".to_owned()]
    );
    let response = read(&mut model, retained);
    assert_eq!(
        decode_read_response_with_limits(&response, VariableAccessLimits::default())
            .unwrap()
            .1
            .results,
        [AccessResult::Success(Data::Integer(2))]
    );
}
#[test]
fn member_and_aggregate_quota_failures_are_correlated_and_do_not_consume_storage() {
    for limits in [
        DataSetLimits {
            max_members_per_data_set: 1,
            ..DataSetLimits::default()
        },
        DataSetLimits {
            max_total_members: 1,
            ..DataSetLimits::default()
        },
    ] {
        let mut model = array_model();
        model.data_sets = DataSetRegistry::new(limits).unwrap();
        let list = ObjectName::AssociationSpecific(b"bounded");
        let rejected = model
            .dispatch_association(
                &definition_request(31, list, &[0, 1]),
                subject().association,
            )
            .unwrap();
        assert_definition_error(&rejected, 31, 3, 4);
        assert_eq!(
            model.data_sets.dynamic_references(subject().association),
            [] as [std::string::String; 0]
        );
        model
            .dispatch_association(&definition_request(32, list, &[1]), subject().association)
            .unwrap();
        let response = read(&mut model, list);
        assert_eq!(
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .unwrap()
                .1
                .results,
            [AccessResult::Success(Data::Integer(2))]
        );
    }
}
