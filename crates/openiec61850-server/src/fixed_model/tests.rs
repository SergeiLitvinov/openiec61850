mod aggregate_authorization;
mod aggregate_writes;
#[cfg(feature = "std")]
#[allow(
    dead_code,
    reason = "Shared association fixture includes other protocol scenarios"
)]
mod caller_files;
#[allow(
    dead_code,
    reason = "Shared association fixture also supports MMS release/abort tests"
)]
mod caller_settings;
mod cross_device_logs;
mod data_set_management_authorization;
mod data_set_tests;
mod discovery_authorization;
mod process_events;
mod reconfiguration;
pub(super) mod report_projections;
pub(super) mod runtime_mapping;
use super::*;
use crate::authorization::{
    AuthenticationEvidence, AuthorizationEffect, AuthorizationLimits, AuthorizationRule, DenyAll,
    RuleSetAuthorization,
};
use crate::report_control::AssociationId;
use openiec61850_mms::confirmed::{decode_identify_response, encode_identify_request};
use openiec61850_mms::services::{
    GetNameListRequest, NameListLimits, decode_get_name_list_response_with_limits,
    encode_get_name_list_request,
};
use openiec61850_mms::variable_access::{
    DeleteNamedVariableListRequest, NamedVariableListWithAccess, ReadRequest, VariableAccessLimits,
    WriteRequest, decode_delete_named_variable_list_response,
    decode_get_named_variable_list_attributes_response_with_access,
    decode_read_response_with_limits, decode_write_response_with_limits,
    encode_define_named_variable_list_request_with_access,
    encode_delete_named_variable_list_request, encode_get_named_variable_list_attributes_request,
    encode_read_request_with_limits, encode_write_request_with_limits,
};

fn model() -> FixedMmsModel {
    let variable = |item: &[u8]| {
        let mut encoded_value = Vec::new();
        encode_data(&Data::Boolean(false), &mut encoded_value).expect("boolean");
        FixedVariable {
            domain: b"LD0".to_vec(),
            item: item.to_vec(),
            encoded_value,
        }
    };
    FixedMmsModel::new_variables(
        b"open-libiec61850",
        b"fixed",
        env!("CARGO_PKG_VERSION").as_bytes(),
        vec![
            variable(b"LLN0$ST$Mod$stVal"),
            variable(b"XCBR1$ST$Pos$stVal"),
        ],
        FixedModelLimits::default(),
    )
    .expect("fixed model")
}

fn name(item: &[u8]) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: item,
    }
}

fn subject() -> AuthorizationSubject<'static> {
    AuthorizationSubject {
        association: AssociationId(7),
        principal: Some("operator"),
        evidence: AuthenticationEvidence {
            acse: true,
            tls: false,
        },
    }
}

#[test]
fn dispatches_identity_and_discovery_from_owned_model() {
    let mut model = model();
    let mut request = Vec::new();
    encode_identify_request(1, &mut request);
    let response = model.dispatch(&request).expect("Identify");
    assert_eq!(
        model
            .dispatch_association_with_response_limit(
                &request,
                subject().association,
                response.len()
            )
            .unwrap(),
        response
    );
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, subject().association, response.len() - 1),
        Err(FixedModelError::Confirmed(ConfirmedError::BerSlice(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { required }
        ))) if required == response.len()
    ));
    assert!(matches!(
        model.dispatch_authorized_with_response_limit(&request, subject(), &DenyAll, 1),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let (_, identity) = decode_identify_response(&response).expect("identity response");
    assert_eq!(identity.vendor_name, b"open-libiec61850");

    request.clear();
    encode_get_name_list_request(
        2,
        GetNameListRequest {
            object_class: ObjectClass::Domain,
            object_scope: ObjectScope::VmdSpecific,
            continue_after: None,
        },
        &mut request,
    )
    .expect("domain request");
    let response = model.dispatch(&request).expect("domains");
    let (_, page) = decode_get_name_list_response_with_limits(&response, NameListLimits::default())
        .expect("domain response");
    assert_eq!(page.identifiers, [b"LD0".as_slice()]);

    request.clear();
    encode_get_name_list_request(
        3,
        GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::DomainSpecific(b"LD0"),
            continue_after: None,
        },
        &mut request,
    )
    .expect("variable request");
    let response = model.dispatch(&request).expect("variables");
    let (_, page) = decode_get_name_list_response_with_limits(&response, NameListLimits::default())
        .expect("variable response");
    assert_eq!(
        page.identifiers,
        [
            b"LLN0$ST$Mod$stVal".as_slice(),
            b"XCBR1$ST$Pos$stVal".as_slice(),
        ]
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered define/directory/attributes/read/write/delete/disconnect lifecycle"
)]
fn dispatches_isolated_dynamic_data_set_lifecycle() {
    let owner = AssociationId(11);
    let other = AssociationId(12);
    let set = ObjectName::AssociationSpecific(b"events");
    let definition = NamedVariableListWithAccess {
        name: set,
        variables: vec![
            VariableSpecification {
                name: name(b"LLN0$ST$Mod$stVal"),
                alternate_access: None,
            },
            VariableSpecification {
                name: name(b"XCBR1$ST$Pos$stVal"),
                alternate_access: None,
            },
        ],
    };
    let mut model = model();
    let mut request = Vec::new();
    encode_define_named_variable_list_request_with_access(20, &definition, &mut request)
        .expect("define request");
    let mut expected = Vec::new();
    encode_define_named_variable_list_response(20, &mut expected);
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, owner, expected.len() - 1),
        Err(FixedModelError::ResourceLimit(
            "data-set define response bytes"
        ))
    ));
    let response = model
        .dispatch_association_with_response_limit(&request, owner, expected.len())
        .expect("define response");
    assert_eq!(
        openiec61850_mms::variable_access::decode_define_named_variable_list_response(&response),
        Ok(20)
    );
    assert!(model.dispatch_association(&request, other).is_ok());

    request.clear();
    encode_get_named_variable_list_attributes_request(21, set, &mut request)
        .expect("attributes request");
    let response = model
        .dispatch_association(&request, owner)
        .expect("attributes response");
    let (_, attributes) = decode_get_named_variable_list_attributes_response_with_access(&response)
        .expect("attributes");
    assert!(attributes.deletable);
    assert_eq!(attributes.variables, definition.variables);

    request.clear();
    encode_get_name_list_request(
        22,
        GetNameListRequest {
            object_class: ObjectClass::NamedVariableList,
            object_scope: ObjectScope::AssociationSpecific,
            continue_after: None,
        },
        &mut request,
    )
    .expect("directory request");
    let response = model
        .dispatch_association(&request, owner)
        .expect("directory response");
    let (_, page) = decode_get_name_list_response_with_limits(&response, NameListLimits::default())
        .expect("directory");
    assert_eq!(page.identifiers, [b"events".as_slice()]);

    request.clear();
    encode_read_request_with_limits(
        23,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::VariableListName(set),
        },
        VariableAccessLimits::default(),
        &mut request,
    )
    .expect("named-list Read request");
    let response = model
        .dispatch_association(&request, owner)
        .expect("named-list Read response");
    let (_, read) = decode_read_response_with_limits(&response, VariableAccessLimits::default())
        .expect("named-list Read");
    assert!(matches!(
        read.results.as_slice(),
        [
            AccessResult::Success(Data::Boolean(false)),
            AccessResult::Success(Data::Boolean(false))
        ]
    ));

    request.clear();
    encode_write_request_with_limits(
        24,
        &WriteRequest {
            variables: VariableAccess::VariableListName(set),
            values: vec![Data::Boolean(true), Data::Boolean(true)],
        },
        VariableAccessLimits::default(),
        &mut request,
    )
    .expect("named-list Write request");
    let response = model
        .dispatch_association(&request, owner)
        .expect("named-list Write response");
    assert_eq!(
        decode_write_response_with_limits(&response, VariableAccessLimits::default())
            .expect("named-list Write")
            .1,
        [WriteResult::Success, WriteResult::Success]
    );

    request.clear();
    let delete = DeleteNamedVariableListRequest {
        scope: DeleteScope::Specific,
        names: vec![set],
        domain: None,
    };
    encode_delete_named_variable_list_request(25, &delete, &mut request).expect("delete request");
    expected.clear();
    encode_delete_named_variable_list_response(
        25,
        DeleteNamedVariableListResponse {
            number_matched: 1,
            number_deleted: 1,
        },
        &mut expected,
    );
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, owner, expected.len() - 1),
        Err(FixedModelError::ResourceLimit(
            "data-set delete response bytes"
        ))
    ));
    let response = model
        .dispatch_association_with_response_limit(&request, owner, expected.len())
        .expect("delete response");
    assert_eq!(
        decode_delete_named_variable_list_response(&response)
            .expect("delete counters")
            .1,
        DeleteNamedVariableListResponse {
            number_matched: 1,
            number_deleted: 1,
        }
    );
    assert!(model.dispatch_association(&request, owner).is_ok());

    request.clear();
    encode_get_named_variable_list_attributes_request(26, set, &mut request)
        .expect("other-owner attributes request");
    assert!(model.dispatch_association(&request, other).is_ok());
    model.disconnect(other);
    request.clear();
    encode_get_named_variable_list_attributes_request(27, set, &mut request)
        .expect("attributes request");
    let response = model.dispatch_association(&request, other).unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
    assert_eq!(error.invoke_id, 27);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 2);
}

#[test]
fn preserves_dynamic_data_set_alternate_access_in_attributes() {
    let definition = NamedVariableListWithAccess {
        name: ObjectName::AssociationSpecific(b"selected"),
        variables: vec![VariableSpecification {
            name: name(b"LLN0$ST$Mod$stVal"),
            alternate_access: Some(AlternateAccess::Index(0)),
        }],
    };
    let mut request = Vec::new();
    encode_define_named_variable_list_request_with_access(30, &definition, &mut request)
        .expect("define request");
    let mut model = model();
    model
        .dispatch_association(&request, AssociationId(1))
        .unwrap();
    request.clear();
    encode_get_named_variable_list_attributes_request(31, definition.name, &mut request).unwrap();
    let response = model
        .dispatch_association(&request, AssociationId(1))
        .unwrap();
    let (_, attributes) =
        decode_get_named_variable_list_attributes_response_with_access(&response).unwrap();
    assert_eq!(attributes.variables, definition.variables);
    assert_eq!(
        model
            .dispatch_association_with_response_limit(&request, AssociationId(1), response.len())
            .unwrap(),
        response
    );
    assert!(
        model
            .dispatch_association_with_response_limit(
                &request,
                AssociationId(1),
                response.len() - 1
            )
            .is_err()
    );
    for owner in [AssociationId(1), AssociationId(2)] {
        assert!(matches!(
            model.dispatch_authorized_with_response_limit(
                &request,
                AuthorizationSubject {
                    association: owner,
                    ..subject()
                },
                &DenyAll,
                1,
            ),
            Err(FixedModelError::ResourceLimit("negative response bytes"))
        ));
    }
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, AssociationId(2), 1),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
}

#[test]
fn authorized_dispatch_denies_by_default_and_never_mutates_denied_writes() {
    let mut model = model();
    let limits = VariableAccessLimits::default();
    let mut request = Vec::new();
    encode_write_request_with_limits(
        4,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![
                name(b"LLN0$ST$Mod$stVal"),
                name(b"XCBR1$ST$Pos$stVal"),
            ]),
            values: vec![Data::Boolean(true), Data::Boolean(true)],
        },
        limits,
        &mut request,
    )
    .expect("Write request");

    let response = model
        .dispatch_authorized(&request, subject(), &DenyAll)
        .expect("denied Write response");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [
            WriteResult::Failure(OBJECT_ACCESS_DENIED),
            WriteResult::Failure(OBJECT_ACCESS_DENIED),
        ]
    );

    let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).expect("policy");
    policy
        .add_rule(AuthorizationRule {
            effect: AuthorizationEffect::Permit,
            principal: Some("operator".to_owned()),
            service: AuthorizedService::Write,
            object_prefix: "LD0/LLN0".to_owned(),
            require_acse: true,
            require_tls: false,
        })
        .expect("permit rule");
    let response = model
        .dispatch_authorized(&request, subject(), &policy)
        .expect("partially authorized Write response");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [
            WriteResult::Success,
            WriteResult::Failure(OBJECT_ACCESS_DENIED),
        ]
    );

    request.clear();
    encode_read_request_with_limits(
        5,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![
                name(b"LLN0$ST$Mod$stVal"),
                name(b"XCBR1$ST$Pos$stVal"),
            ]),
        },
        limits,
        &mut request,
    )
    .expect("Read request");
    let response = model.dispatch(&request).expect("Read");
    assert_eq!(
        model
            .dispatch_association_with_response_limit(
                &request,
                subject().association,
                response.len()
            )
            .unwrap(),
        response
    );
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, subject().association, response.len() - 1),
        Err(FixedModelError::VariableAccess(VariableAccessError::BerSlice(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { required }
        ))) if required == response.len()
    ));
    let (_, response) = decode_read_response_with_limits(&response, limits).expect("Read response");
    assert!(matches!(
        response.results.as_slice(),
        [
            AccessResult::Success(Data::Boolean(true)),
            AccessResult::Success(Data::Boolean(false)),
        ]
    ));

    request.clear();
    encode_identify_request(6, &mut request);
    let response = model
        .dispatch_authorized(&request, subject(), &DenyAll)
        .unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
    assert_eq!(error.invoke_id, 6);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 3);
}

#[test]
fn writes_and_reads_ordered_per_item_results() {
    let mut model = model();
    let limits = VariableAccessLimits::default();
    let mut request = Vec::new();
    encode_write_request_with_limits(
        4,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![
                name(b"LLN0$ST$Mod$stVal"),
                name(b"missing"),
            ]),
            values: vec![Data::Boolean(true), Data::Boolean(true)],
        },
        limits,
        &mut request,
    )
    .expect("Write request");
    let index = model.position(name(b"LLN0$ST$Mod$stVal")).unwrap();
    let original = model.variables[index].encoded_value.clone();
    let mut reserved = Vec::new();
    encode_write_response(
        4,
        &[WriteResult::Failure(OBJECT_ACCESS_DENIED); 2],
        &mut reserved,
    );
    assert!(matches!(
        model.dispatch_association_with_response_limit(
            &request,
            subject().association,
            reserved.len() - 1
        ),
        Err(FixedModelError::ResourceLimit("write response bytes"))
    ));
    assert_eq!(model.variables[index].encoded_value, original);
    let response = model
        .dispatch_association_with_response_limit(&request, subject().association, reserved.len())
        .expect("Write");
    let (_, results) =
        decode_write_response_with_limits(&response, limits).expect("Write response");
    assert_eq!(
        results,
        [
            WriteResult::Success,
            WriteResult::Failure(OBJECT_NON_EXISTENT)
        ]
    );

    request.clear();
    encode_read_request_with_limits(
        5,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![
                name(b"LLN0$ST$Mod$stVal"),
                name(b"missing"),
            ]),
        },
        limits,
        &mut request,
    )
    .expect("Read request");
    let response = model.dispatch(&request).expect("Read");
    let (_, response) = decode_read_response_with_limits(&response, limits).expect("Read response");
    assert!(matches!(
        response.results.as_slice(),
        [
            AccessResult::Success(Data::Boolean(true)),
            AccessResult::Failure(OBJECT_NON_EXISTENT)
        ]
    ));
}

#[test]
fn stores_non_boolean_values_without_type_changes() {
    let mut encoded_value = Vec::new();
    encode_data(&Data::Integer(1), &mut encoded_value).expect("integer");
    let mut model = FixedMmsModel::new_variables(
        b"vendor",
        b"typed",
        b"1",
        vec![FixedVariable {
            domain: b"LD0".to_vec(),
            item: b"LLN0$ST$Beh$stVal".to_vec(),
            encoded_value,
        }],
        FixedModelLimits::default(),
    )
    .expect("typed model");
    let limits = VariableAccessLimits::default();
    let mut request = Vec::new();
    encode_write_request_with_limits(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![name(b"LLN0$ST$Beh$stVal")]),
            values: vec![Data::Integer(2)],
        },
        limits,
        &mut request,
    )
    .expect("integer Write");
    let response = model.dispatch(&request).expect("Write");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [WriteResult::Success]
    );
    request.clear();
    encode_write_request_with_limits(
        2,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![name(b"LLN0$ST$Beh$stVal")]),
            values: vec![Data::Boolean(true)],
        },
        limits,
        &mut request,
    )
    .expect("mistyped Write");
    let response = model.dispatch(&request).expect("Write");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [WriteResult::Failure(TYPE_INCONSISTENT)]
    );
}

#[test]
fn rejects_recursive_structure_shape_changes() {
    let mut encoded_value = Vec::new();
    encode_data(
        &Data::Structure(vec![Data::Boolean(false), Data::Integer(1)]),
        &mut encoded_value,
    )
    .expect("structure");
    let mut model = FixedMmsModel::new_variables(
        b"vendor",
        b"structured",
        b"1",
        vec![FixedVariable {
            domain: b"LD0".to_vec(),
            item: b"LLN0$CF$Cfg$set".to_vec(),
            encoded_value,
        }],
        FixedModelLimits::default(),
    )
    .expect("structured model");
    let limits = VariableAccessLimits::default();
    let mut request = Vec::new();
    encode_write_request_with_limits(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![name(b"LLN0$CF$Cfg$set")]),
            values: vec![Data::Structure(vec![
                Data::Boolean(true),
                Data::Unsigned(1),
            ])],
        },
        limits,
        &mut request,
    )
    .expect("mistyped structure Write");
    let response = model.dispatch(&request).expect("Write");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [WriteResult::Failure(TYPE_INCONSISTENT)]
    );
}

fn array_model() -> FixedMmsModel {
    let mut encoded_value = Vec::new();
    encode_data(
        &Data::Array(vec![Data::Integer(1), Data::Integer(2), Data::Integer(3)]),
        &mut encoded_value,
    )
    .expect("array");
    FixedMmsModel::new_variables(
        b"vendor",
        b"array",
        b"1",
        vec![FixedVariable {
            domain: b"LD0".to_vec(),
            item: b"LLN0$MX$A$instMag".to_vec(),
            encoded_value,
        }],
        FixedModelLimits::default(),
    )
    .expect("array model")
}

fn array_specification(access: AlternateAccess<'static>) -> VariableSpecification<'static> {
    VariableSpecification {
        name: name(b"LLN0$MX$A$instMag"),
        alternate_access: Some(access),
    }
}

#[test]
fn writes_index_and_reads_range() {
    let mut model = array_model();
    let limits = VariableAccessLimits::default();
    let mut request = Vec::new();
    encode_write_request_with_limits(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariableSpecifications(vec![array_specification(
                AlternateAccess::Index(1),
            )]),
            values: vec![Data::Integer(9)],
        },
        limits,
        &mut request,
    )
    .expect("indexed Write");
    let response = model.dispatch(&request).expect("Write");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [WriteResult::Success]
    );

    request.clear();
    encode_read_request_with_limits(
        2,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariableSpecifications(vec![array_specification(
                AlternateAccess::IndexRange {
                    low_index: 1,
                    number_of_elements: 2,
                },
            )]),
        },
        limits,
        &mut request,
    )
    .expect("ranged Read");
    let response = model.dispatch(&request).expect("Read");
    let response = decode_read_response_with_limits(&response, limits)
        .expect("Read response")
        .1;
    assert!(matches!(
        response.results.as_slice(),
        [AccessResult::Success(Data::Array(values))]
            if matches!(values.as_slice(), [Data::Integer(9), Data::Integer(3)])
    ));
}

#[test]
fn writes_range_and_reads_index() {
    let mut model = array_model();
    let limits = VariableAccessLimits::default();
    let mut request = Vec::new();
    encode_write_request_with_limits(
        3,
        &WriteRequest {
            variables: VariableAccess::ListOfVariableSpecifications(vec![array_specification(
                AlternateAccess::IndexRange {
                    low_index: 0,
                    number_of_elements: 2,
                },
            )]),
            values: vec![Data::Array(vec![Data::Integer(7), Data::Integer(8)])],
        },
        limits,
        &mut request,
    )
    .expect("ranged Write");
    let response = model.dispatch(&request).expect("Write");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [WriteResult::Success]
    );

    request.clear();
    encode_read_request_with_limits(
        4,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariableSpecifications(vec![array_specification(
                AlternateAccess::Index(1),
            )]),
        },
        limits,
        &mut request,
    )
    .expect("indexed Read");
    let response = model.dispatch(&request).expect("Read");
    let response = decode_read_response_with_limits(&response, limits)
        .expect("Read response")
        .1;
    assert!(matches!(
        response.results.as_slice(),
        [AccessResult::Success(Data::Integer(8))]
    ));
}

#[test]
fn reads_and_writes_all_array_elements() {
    let mut model = array_model();
    let limits = VariableAccessLimits::default();
    let access = VariableAccess::ListOfVariableSpecifications(vec![array_specification(
        AlternateAccess::AllElements,
    )]);
    let replacement = Data::Array(vec![Data::Integer(4), Data::Integer(5), Data::Integer(6)]);
    let mut request = Vec::new();
    encode_write_request_with_limits(
        5,
        &WriteRequest {
            variables: access.clone(),
            values: vec![replacement.clone()],
        },
        limits,
        &mut request,
    )
    .expect("all-elements Write");
    let response = model.dispatch(&request).expect("Write");
    assert_eq!(
        decode_write_response_with_limits(&response, limits)
            .expect("Write response")
            .1,
        [WriteResult::Success]
    );

    request.clear();
    encode_read_request_with_limits(
        6,
        &ReadRequest {
            specification_with_result: false,
            variables: access,
        },
        limits,
        &mut request,
    )
    .expect("all-elements Read");
    let response = model.dispatch(&request).expect("Read");
    let response = decode_read_response_with_limits(&response, limits)
        .expect("Read response")
        .1;
    assert_eq!(response.results, [AccessResult::Success(replacement)]);
}

#[test]
fn replaces_named_structure_component_shape_safely() {
    let mut value = Data::Structure(vec![Data::Boolean(false), Data::Integer(1)]);
    let names = [
        ComponentSchema {
            name: b"enabled".to_vec(),
            children: Vec::new(),
        },
        ComponentSchema {
            name: b"level".to_vec(),
            children: Vec::new(),
        },
    ];
    let level = AlternateAccess::Component(b"level");
    assert!(replace_selected_data(
        &mut value,
        Some(&level),
        &names,
        &Data::Integer(7),
    ));
    assert_eq!(
        value,
        Data::Structure(vec![Data::Boolean(false), Data::Integer(7)])
    );
    let enabled = AlternateAccess::Component(b"enabled");
    assert!(!replace_selected_data(
        &mut value,
        Some(&enabled),
        &names,
        &Data::Integer(1),
    ));
}

#[test]
fn reads_and_atomically_writes_nested_selection_path() {
    let schema = [ComponentSchema {
        name: b"samples".to_vec(),
        children: vec![ComponentSchema {
            name: b"value".to_vec(),
            children: Vec::new(),
        }],
    }];
    let mut data = Data::Structure(vec![Data::Array(vec![
        Data::Structure(vec![Data::Integer(1)]),
        Data::Structure(vec![Data::Integer(2)]),
    ])]);
    let path = AlternateAccess::Path(vec![
        AlternateAccessStep::Component(b"samples"),
        AlternateAccessStep::Index(1),
        AlternateAccessStep::Component(b"value"),
    ]);
    assert_eq!(
        select_data(data.clone(), Some(&path), &schema),
        Some(Data::Integer(2))
    );
    assert!(replace_selected_data(
        &mut data,
        Some(&path),
        &schema,
        &Data::Integer(7),
    ));
    assert_eq!(
        select_data(data.clone(), Some(&path), &schema),
        Some(Data::Integer(7))
    );
    let before = data.clone();
    assert!(!replace_selected_data(
        &mut data,
        Some(&path),
        &schema,
        &Data::Boolean(true),
    ));
    assert_eq!(data, before);
}

#[test]
fn name_list_pages_filter_and_sort_before_truncation_and_reject_invalid_configuration() {
    let mut model = model();
    model.set_name_list_page_size(1).unwrap();
    for invalid in [0, 1025] {
        assert!(model.set_name_list_page_size(invalid).is_err());
    }
    let mut marker = None;
    let mut collected = Vec::new();
    for (id, expected_more) in [(91, true), (92, false)] {
        let mut request = Vec::new();
        encode_get_name_list_request(
            id,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::DomainSpecific(b"LD0"),
                continue_after: marker.as_deref(),
            },
            &mut request,
        )
        .unwrap();
        let response = model.dispatch(&request).unwrap();
        let (actual_id, page) =
            decode_get_name_list_response_with_limits(&response, NameListLimits::default())
                .unwrap();
        assert_eq!(actual_id, id);
        assert_eq!(page.more_follows, expected_more);
        assert_eq!(page.identifiers.len(), 1);
        marker = Some(page.identifiers[0].to_vec());
        collected.push(page.identifiers[0].to_vec());
    }
    assert_eq!(
        collected,
        vec![
            b"LLN0$ST$Mod$stVal".to_vec(),
            b"XCBR1$ST$Pos$stVal".to_vec()
        ]
    );
    let mut request = Vec::new();
    encode_get_name_list_request(
        93,
        GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::DomainSpecific(b"LD0"),
            continue_after: marker.as_deref(),
        },
        &mut request,
    )
    .unwrap();
    let response = model.dispatch(&request).unwrap();
    let (_, page) =
        decode_get_name_list_response_with_limits(&response, NameListLimits::default()).unwrap();
    assert_eq!(page.identifiers, [] as [&[u8]; 0]);
    assert!(!page.more_follows);
}

#[test]
fn discovery_byte_budget_handles_ber_boundaries_and_preserves_progress() {
    let items = [vec![b'A'; 120], vec![b'B'; 128], vec![b'C'; 140]];
    let mut model = FixedMmsModel::new_variables(
        b"test",
        b"paged",
        b"1",
        items
            .iter()
            .map(|item| FixedVariable {
                domain: b"LD0".to_vec(),
                item: item.clone(),
                encoded_value: vec![0x83, 1, 0],
            })
            .collect(),
        FixedModelLimits::default(),
    )
    .unwrap();
    let request = |id, continue_after: Option<&[u8]>| {
        let mut bytes = Vec::new();
        encode_get_name_list_request(
            id,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::DomainSpecific(b"LD0"),
                continue_after,
            },
            &mut bytes,
        )
        .unwrap();
        bytes
    };
    for id in [127, 128, u32::MAX] {
        for count in 1..=items.len() {
            let mut expected = Vec::new();
            let names = items[..count].iter().map(Vec::as_slice).collect::<Vec<_>>();
            encode_get_name_list_response(id, &names, count < items.len(), &mut expected).unwrap();
            let request = request(id, None);
            let result = model
                .dispatch_association_with_response_limit(
                    &request,
                    subject().association,
                    expected.len(),
                )
                .unwrap();
            assert_eq!(result, expected);
            let smaller = model.dispatch_association_with_response_limit(
                &request,
                subject().association,
                expected.len() - 1,
            );
            if count == 1 {
                assert!(matches!(
                    smaller,
                    Err(FixedModelError::ResourceLimit("name-list response bytes"))
                ));
            } else {
                let smaller = smaller.unwrap();
                let (_, page) =
                    decode_get_name_list_response_with_limits(&smaller, NameListLimits::default())
                        .unwrap();
                assert_eq!(page.identifiers.len(), count - 1);
                assert!(page.more_follows);
            }
        }
        // A fitting page resumed from its exact last name neither repeats nor skips a name.
        let mut marker = None;
        let mut observed = Vec::new();
        loop {
            let request = request(id, marker.as_deref());
            let response = model
                .dispatch_association_with_response_limit(&request, subject().association, 170)
                .unwrap();
            assert!(response.len() <= 170);
            let (_, page) =
                decode_get_name_list_response_with_limits(&response, NameListLimits::default())
                    .unwrap();
            assert_ne!(page.identifiers, [] as [&[u8]; 0]);
            observed.extend(page.identifiers.iter().map(|name| name.to_vec()));
            marker = page.identifiers.last().map(|name| name.to_vec());
            if !page.more_follows {
                break;
            }
        }
        assert_eq!(observed, items);
    }
    let request = request(128, Some(b"AB-removed"));
    let response = model
        .dispatch_association_with_response_limit(&request, subject().association, 170)
        .unwrap();
    let (_, page) =
        decode_get_name_list_response_with_limits(&response, NameListLimits::default()).unwrap();
    assert_eq!(page.identifiers, [items[1].as_slice()]);
    assert!(page.more_follows);
}

#[test]
fn empty_discovery_has_a_complete_pdu_budget_and_authorization_precedes_pagination() {
    let mut model = model();
    let mut request = Vec::new();
    encode_get_name_list_request(
        128,
        GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::DomainSpecific(b"LD0"),
            continue_after: Some(b"ZZZ"),
        },
        &mut request,
    )
    .unwrap();
    let empty = model.dispatch(&request).unwrap();
    assert_eq!(
        model
            .dispatch_association_with_response_limit(&request, subject().association, empty.len())
            .unwrap(),
        empty
    );
    assert!(matches!(
        model.dispatch_association_with_response_limit(
            &request,
            subject().association,
            empty.len() - 1
        ),
        Err(FixedModelError::ResourceLimit(_))
    ));
    let denied = model
        .dispatch_authorized(&request, subject(), &DenyAll)
        .unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&denied).unwrap();
    assert_eq!(error.invoke_id, 128);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 3);
    assert!(matches!(
        model.dispatch_authorized_with_response_limit(
            &request,
            subject(),
            &DenyAll,
            denied.len() - 1
        ),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
}
