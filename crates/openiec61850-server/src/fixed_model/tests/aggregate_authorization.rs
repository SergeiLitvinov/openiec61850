//! Remote aggregate reads must not bypass authorization of flattened source declarations.
use super::*;
use crate::authorization::{AuthorizationDecision, AuthorizationDenyReason, AuthorizationRequest};
use alloc::boxed::Box;
use core::cell::RefCell;
use openiec61850_mms::variable_access::type_description::{TypeDescription, TypeLimits};
use openiec61850_mms::variable_access::{AlternateAccessBranch, AlternateAccessStep};
#[derive(Default)]
struct Policy {
    seen: RefCell<Vec<String>>,
    deny_parent: bool,
    denied: Option<&'static str>,
    permit_secrets: bool,
}
impl AuthorizationPolicy for Policy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        self.seen.borrow_mut().push(request.object_reference.into());
        if (request.object_reference.ends_with("Secret") && !self.permit_secrets)
            || self.denied == Some(request.object_reference)
            || (self.deny_parent && request.object_reference == "LD0/MMXU1$ST$Obj")
        {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        } else {
            AuthorizationDecision::Permit
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fixture checks matching authorization and audit records"
)]
fn selected_setting_command_requires_parent_and_leaf_permission() {
    use super::runtime_mapping::{configured, spec};
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    use openiec61850_mms::variable_access::{
        WriteRequest, decode_write_response, encode_write_request,
    };

    let mut model = configured();
    let subject = subject();
    let owner = subject.association;
    let parent = "TestIEDLD0/LLN0$SP$SGCB";
    let leaf = "TestIEDLD0/LLN0$SP$SGCB$ActSG";
    let selected = VariableSpecification {
        alternate_access: Some(AlternateAccess::Component(b"ActSG")),
        ..spec(b"LLN0$SP$SGCB")
    };
    let access = VariableAccess::ListOfVariableSpecifications(vec![selected.clone()]);
    for denied in [Some(parent), Some(leaf), None] {
        let policy = Policy {
            denied,
            ..Policy::default()
        };
        let result = model
            .write_access(
                &access,
                owner,
                &[Data::Unsigned(1)],
                Some((subject, &policy)),
            )
            .unwrap();
        let permitted = denied.is_none();
        assert_eq!(
            result,
            [if permitted {
                WriteResult::Success
            } else {
                WriteResult::Failure(OBJECT_ACCESS_DENIED)
            }]
        );
        assert_eq!(
            model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
            AccessResult::Success(Data::Integer(if permitted { 11 } else { 22 }))
        );
    }
    assert_eq!(
        model.update_local(&selected, &Data::Unsigned(2)).unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    for (component, leaf) in [
        (b"ActSG".as_slice(), leaf),
        (b"EditSG".as_slice(), "TestIEDLD0/LLN0$SP$SGCB$EditSG"),
    ] {
        let access = VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
            alternate_access: Some(AlternateAccess::Component(component)),
            ..spec(b"LLN0$SP$SGCB")
        }]);
        let mut request = Vec::new();
        encode_write_request(
            128,
            &WriteRequest {
                variables: access,
                values: vec![Data::Unsigned(255)],
            },
            &mut request,
        )
        .unwrap();
        for denied in [Some(parent), Some(leaf), None] {
            let policy = Policy {
                denied,
                ..Policy::default()
            };
            let reply = model
                .dispatch_authorized(&request, subject, &policy)
                .unwrap();
            let expected = if denied.is_some() {
                OBJECT_ACCESS_DENIED
            } else {
                11
            };
            assert_eq!(
                decode_write_response(&reply).unwrap(),
                (128, vec![WriteResult::Failure(expected)])
            );
        }
    }
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(11))
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$SP$SGCB$EditSG")),
        AccessResult::Success(Data::Unsigned(0))
    );
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 6)
        .unwrap();
    assert_eq!(records.len(), 6);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.service, TrackedService::SettingGroup);
        assert_eq!(
            record.object_reference,
            if index < 3 {
                leaf
            } else {
                "TestIEDLD0/LLN0$SP$SGCB$EditSG"
            }
        );
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: if index % 3 == 2 { 11 } else { 3 },
            }
        );
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the full lifecycle with the same retained state"
)]
fn opted_in_single_branch_dispatches_one_complete_setting_command() {
    use super::runtime_mapping::{configured, spec};
    use crate::service_tracking::{ServiceTrackingLimits, TrackedService};
    use openiec61850_mms::variable_access::{
        WriteRequest, decode_write_response, encode_write_request,
    };

    let subject = subject();
    let parent = "TestIEDLD0/LLN0$SP$SGCB";
    let leaf = "TestIEDLD0/LLN0$SP$SGCB$ActSG";
    let act = AlternateAccessBranch::Named {
        component_name: b"active",
        path: vec![AlternateAccessStep::Component(b"ActSG")],
    };
    let edit = AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(b"EditSG")]);
    let value = Data::Structure(vec![Data::Unsigned(1)]);
    for (enabled, branches, proposed, denied, expected) in [
        (
            false,
            vec![act.clone()],
            value.clone(),
            None,
            Some(OBJECT_ACCESS_DENIED),
        ),
        (
            true,
            vec![act.clone(), edit],
            Data::Structure(vec![Data::Unsigned(1), Data::Unsigned(2)]),
            None,
            Some(OBJECT_ACCESS_DENIED),
        ),
        (
            true,
            vec![act.clone()],
            Data::Unsigned(1),
            None,
            Some(TYPE_INCONSISTENT),
        ),
        (
            true,
            vec![act.clone()],
            value.clone(),
            Some(parent),
            Some(OBJECT_ACCESS_DENIED),
        ),
        (
            true,
            vec![act.clone()],
            value.clone(),
            Some(leaf),
            Some(OBJECT_ACCESS_DENIED),
        ),
        (true, vec![act], value, None, None),
    ] {
        let mut model = configured();
        if enabled {
            model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
        }
        model
            .enable_service_tracking(ServiceTrackingLimits::default())
            .unwrap();
        let policy = Policy {
            denied,
            ..Policy::default()
        };
        let mut request = Vec::new();
        encode_write_request(
            9,
            &WriteRequest {
                variables: VariableAccess::ListOfVariableSpecifications(vec![
                    VariableSpecification {
                        alternate_access: Some(AlternateAccess::Branches(branches)),
                        ..spec(b"LLN0$SP$SGCB")
                    },
                ]),
                values: vec![proposed],
            },
            &mut request,
        )
        .unwrap();
        let reply = model
            .dispatch_authorized(&request, subject, &policy)
            .unwrap();
        assert_eq!(
            decode_write_response(&reply).unwrap(),
            (
                9,
                vec![expected.map_or(WriteResult::Success, WriteResult::Failure)]
            )
        );
        assert_eq!(
            model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
            AccessResult::Success(Data::Integer(if expected.is_none() { 11 } else { 22 }))
        );
        assert_eq!(
            model.read_local(&spec(b"LLN0$SP$SGCB$EditSG")),
            AccessResult::Success(Data::Unsigned(0))
        );
        if expected.is_none() || denied == Some(leaf) {
            let records = model
                .service_tracking()
                .unwrap()
                .query(0, Some(subject.association), 1)
                .unwrap();
            assert_eq!(records[0].service, TrackedService::SettingGroup);
            assert_eq!(records[0].object_reference, leaf);
        }
    }
}

#[test]
fn setting_root_and_component_reads_audit_as_setting_group() {
    use super::runtime_mapping::{configured, spec};
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    use openiec61850_mms::variable_access::{ReadRequest, encode_read_request};

    let mut model = configured();
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    let reference = "TestIEDLD0/LLN0$SP$SGCB";
    let leaf = "TestIEDLD0/LLN0$SP$SGCB$ActSG";
    let subject = subject();
    for (alternate_access, requested) in [
        (None, reference),
        (Some(AlternateAccess::Component(b"ActSG")), leaf),
    ] {
        let mut request = Vec::new();
        encode_read_request(
            9,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariableSpecifications(vec![
                    VariableSpecification {
                        alternate_access,
                        ..spec(b"LLN0$SP$SGCB")
                    },
                ]),
            },
            &mut request,
        )
        .unwrap();
        for denied in [None, Some(requested)] {
            let policy = Policy {
                denied,
                ..Policy::default()
            };
            model
                .dispatch_authorized(&request, subject, &policy)
                .unwrap();
        }
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(subject.association), 4)
        .unwrap();
    assert_eq!(records.len(), 4);
    for (pair, requested) in records.as_chunks::<2>().0.iter().zip([reference, leaf]) {
        assert!(pair.iter().all(|record| {
            record.object_reference == requested && record.service == TrackedService::SettingGroup
        }));
        assert_eq!(pair[0].result, ServiceResult::Success);
        assert_eq!(
            pair[1].result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: 3,
            }
        );
    }
}

pub(super) fn aggregate_model() -> FixedMmsModel {
    let mut model = FixedMmsModel::new_variables(
        b"test",
        b"aggregate",
        b"1",
        vec![],
        FixedModelLimits::default(),
    )
    .unwrap();
    for (item, value, kind) in [
        (
            &b"MMXU1$ST$Obj$Public"[..],
            Data::Boolean(false),
            TypeDescription::Boolean,
        ),
        (
            &b"MMXU1$ST$Obj$Secret"[..],
            Data::Unsigned(0xdead_beef),
            TypeDescription::Unsigned(32),
        ),
        (
            &b"MMXU1$ST$Obj$Nested$Public"[..],
            Data::Array(vec![
                Data::Unsigned(1),
                Data::Unsigned(2),
                Data::Unsigned(3),
            ]),
            TypeDescription::Array {
                count: 3,
                element: Box::new(TypeDescription::Unsigned(32)),
            },
        ),
        (
            &b"MMXU1$ST$Obj$Nested$Secret"[..],
            Data::Boolean(true),
            TypeDescription::Boolean,
        ),
    ] {
        let mut encoded_value = Vec::new();
        encode_data(&value, &mut encoded_value).unwrap();
        model
            .add_variable(
                FixedVariable {
                    domain: b"LD0".to_vec(),
                    item: item.to_vec(),
                    encoded_value,
                },
                kind,
            )
            .unwrap();
    }
    model
}
pub(super) fn wire_read(
    model: &mut FixedMmsModel,
    variables: VariableAccess<'_>,
    policy: &impl AuthorizationPolicy,
) -> Vec<u8> {
    let mut request = Vec::new();
    encode_read_request_with_limits(
        77,
        &ReadRequest {
            specification_with_result: false,
            variables,
        },
        VariableAccessLimits::default(),
        &mut request,
    )
    .unwrap();
    model
        .dispatch_authorized(&request, subject(), policy)
        .unwrap()
}
fn selected(access: Option<AlternateAccess<'_>>) -> VariableAccess<'_> {
    VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
        name: name(b"MMXU1$ST$Obj"),
        alternate_access: access,
    }])
}
pub(super) fn results(response: &[u8]) -> Vec<AccessResult<'_>> {
    let (id, result) =
        decode_read_response_with_limits(response, VariableAccessLimits::default()).unwrap();
    assert_eq!(id, 77);
    result.results
}
#[test]
fn whole_fc_do_and_nested_subtree_require_every_source_permission() {
    let mut model = aggregate_model();
    for access in [None, Some(AlternateAccess::Component(b"Nested"))] {
        let policy = Policy::default();
        let response = wire_read(&mut model, selected(access), &policy);
        assert_eq!(
            results(&response),
            vec![AccessResult::Failure(OBJECT_ACCESS_DENIED)]
        );
        assert!(
            policy
                .seen
                .borrow()
                .iter()
                .any(|reference| reference.ends_with("Secret"))
        );
    }
    let local = model.read_local(&VariableSpecification {
        name: name(b"MMXU1$ST$Obj"),
        alternate_access: None,
    });
    assert!(matches!(local, AccessResult::Success(Data::Structure(_))));
    let policy = Policy {
        deny_parent: true,
        ..Policy::default()
    };
    let response = wire_read(
        &mut model,
        selected(Some(AlternateAccess::Component(b"Public"))),
        &policy,
    );
    assert_eq!(
        results(&response),
        vec![AccessResult::Failure(OBJECT_ACCESS_DENIED)]
    );
    assert_eq!(policy.seen.borrow().len(), 1);
}
#[test]
fn allowed_projection_excludes_denied_siblings_and_retains_array_selection() {
    let mut model = aggregate_model();
    let policy = Policy::default();
    let response = wire_read(
        &mut model,
        selected(Some(AlternateAccess::Component(b"Public"))),
        &policy,
    );
    assert_eq!(
        results(&response),
        vec![AccessResult::Success(Data::Boolean(false))]
    );
    assert_eq!(
        *policy.seen.borrow(),
        vec!["LD0/MMXU1$ST$Obj", "LD0/MMXU1$ST$Obj$Public"]
    );
    for step in [
        AlternateAccessStep::Index(1),
        AlternateAccessStep::IndexRange {
            low_index: 1,
            number_of_elements: 2,
        },
        AlternateAccessStep::AllElements,
    ] {
        let policy = Policy::default();
        let access = AlternateAccess::Path(vec![
            AlternateAccessStep::Component(b"Nested"),
            AlternateAccessStep::Component(b"Public"),
            step,
        ]);
        let response = wire_read(&mut model, selected(Some(access)), &policy);
        let expected = match step {
            AlternateAccessStep::Index(_) => Data::Unsigned(2),
            AlternateAccessStep::IndexRange { .. } => {
                Data::Array(vec![Data::Unsigned(2), Data::Unsigned(3)])
            }
            _ => Data::Array(vec![
                Data::Unsigned(1),
                Data::Unsigned(2),
                Data::Unsigned(3),
            ]),
        };
        assert_eq!(results(&response), vec![AccessResult::Success(expected)]);
        assert_eq!(
            *policy.seen.borrow(),
            vec!["LD0/MMXU1$ST$Obj", "LD0/MMXU1$ST$Obj$Nested$Public"]
        );
    }
}
#[test]
fn experimental_branches_are_all_authorized_before_publishing_one_result() {
    let mut model = aggregate_model();
    let branches = vec![
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(b"Public")]),
        AlternateAccessBranch::Named {
            component_name: b"array",
            path: vec![
                AlternateAccessStep::Component(b"Nested"),
                AlternateAccessStep::Component(b"Public"),
                AlternateAccessStep::Index(0),
            ],
        },
    ];
    let policy = Policy::default();
    let response = wire_read(
        &mut model,
        selected(Some(AlternateAccess::Branches(branches.clone()))),
        &policy,
    );
    assert_eq!(
        results(&response),
        vec![AccessResult::Failure(OBJECT_NON_EXISTENT)]
    );
    model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
    let response = wire_read(
        &mut model,
        selected(Some(AlternateAccess::Branches(branches))),
        &Policy::default(),
    );
    assert_eq!(
        results(&response),
        vec![AccessResult::Success(Data::Structure(vec![
            Data::Boolean(false),
            Data::Unsigned(1)
        ]))]
    );
    let branches = vec![
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(b"Public")]),
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(b"Secret")]),
    ];
    let response = wire_read(
        &mut model,
        selected(Some(AlternateAccess::Branches(branches))),
        &Policy::default(),
    );
    assert_eq!(
        results(&response),
        vec![AccessResult::Failure(OBJECT_ACCESS_DENIED)]
    );
}
#[test]
fn denied_named_list_access_does_not_resolve_members_or_disclose_existence() {
    use openiec61850_mms::error_pdu::decode_confirmed_error;
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$denied".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    for (item, reference) in [
        (&b"LLN0$denied"[..], "LD0/LLN0$denied"),
        (&b"LLN0$missing"[..], "LD0/LLN0$missing"),
    ] {
        let policy = Policy {
            denied: Some(reference),
            ..Policy::default()
        };
        let variables = VariableAccess::VariableListName(name(item));
        let mut read = Vec::new();
        encode_read_request_with_limits(
            81,
            &ReadRequest {
                specification_with_result: false,
                variables: variables.clone(),
            },
            VariableAccessLimits::default(),
            &mut read,
        )
        .unwrap();
        let mut write = Vec::new();
        encode_write_request_with_limits(
            81,
            &WriteRequest {
                variables,
                values: vec![Data::Boolean(true)],
            },
            VariableAccessLimits::default(),
            &mut write,
        )
        .unwrap();
        for bytes in [read, write] {
            let response = model
                .dispatch_authorized(&bytes, subject(), &policy)
                .unwrap();
            let error = decode_confirmed_error(&response).unwrap();
            assert_eq!(error.invoke_id, 81);
            assert_eq!(
                (
                    error.service_error.error_class.class,
                    error.service_error.error_class.value
                ),
                (7, 3)
            );
        }
        assert_eq!(*policy.seen.borrow(), [reference, reference]);
    }
}

#[test]
fn named_set_keeps_member_results_and_cannot_launder_aggregate_permission() {
    let mut model = aggregate_model();
    model
        .data_sets_mut()
        .define_static_with_access(
            "LD0/MMXU1$events".into(),
            vec![
                crate::data_set::DataSetMember::new("LD0/MMXU1$ST$Obj".into(), None).unwrap(),
                crate::data_set::DataSetMember::new(
                    "LD0/MMXU1$ST$Obj".into(),
                    Some(&AlternateAccess::Component(b"Public")),
                )
                .unwrap(),
            ],
        )
        .unwrap();
    let response = wire_read(
        &mut model,
        VariableAccess::VariableListName(name(b"MMXU1$events")),
        &Policy::default(),
    );
    assert_eq!(
        results(&response),
        vec![
            AccessResult::Failure(OBJECT_ACCESS_DENIED),
            AccessResult::Success(Data::Boolean(false))
        ]
    );
}
#[test]
fn invalid_selectors_and_direct_leaf_reads_preserve_existing_wire_results() {
    let mut model = aggregate_model();
    for access in [
        AlternateAccess::Component(b"missing"),
        AlternateAccess::Index(0),
    ] {
        let response = wire_read(&mut model, selected(Some(access)), &Policy::default());
        assert_eq!(
            results(&response),
            vec![AccessResult::Failure(OBJECT_NON_EXISTENT)]
        );
    }
    let response = wire_read(
        &mut model,
        VariableAccess::ListOfVariables(vec![
            name(b"MMXU1$ST$Obj$Public"),
            name(b"MMXU1$ST$Obj$Secret"),
        ]),
        &Policy::default(),
    );
    assert_eq!(
        results(&response),
        vec![
            AccessResult::Success(Data::Boolean(false)),
            AccessResult::Failure(OBJECT_ACCESS_DENIED)
        ]
    );
}

fn metadata_error(response: &[u8], id: u32) {
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(response).unwrap();
    assert_eq!(error.invoke_id, id);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 3);
    assert!(error.service_error.additional_description.is_none());
    assert!(!response.windows(6).any(|bytes| bytes == b"Secret"));
}
pub(super) fn type_request(item: &[u8]) -> Vec<u8> {
    let mut request = Vec::new();
    openiec61850_mms::variable_access::type_description::encode_request(
        81,
        name(item),
        TypeLimits::default(),
        &mut request,
    )
    .unwrap();
    request
}
#[test]
fn aggregate_type_description_cannot_reveal_denied_source_names_or_schema() {
    use openiec61850_mms::variable_access::type_description::decode_response;
    let mut model = aggregate_model();
    let request = type_request(b"MMXU1$ST$Obj");
    let response = model
        .dispatch_authorized(&request, subject(), &Policy::default())
        .unwrap();
    metadata_error(&response, 81);
    let response = model
        .dispatch_authorized(
            &request,
            subject(),
            &Policy {
                permit_secrets: true,
                ..Policy::default()
            },
        )
        .unwrap();
    let (id, attributes) = decode_response(&response, TypeLimits::default()).unwrap();
    assert_eq!(id, 81);
    let TypeDescription::Structure(fields) = attributes.description else {
        panic!()
    };
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[1].name.as_deref(), Some(&b"Secret"[..]));
    // Explicit unprotected dispatch keeps its existing local/application contract.
    let response = model.dispatch(&request).unwrap();
    assert!(decode_response(&response, TypeLimits::default()).is_ok());
}
#[test]
fn permitted_leaf_type_stays_available_and_parent_denial_precedes_child_checks() {
    use openiec61850_mms::variable_access::type_description::decode_response;
    let mut model = aggregate_model();
    let policy = Policy::default();
    let request = type_request(b"MMXU1$ST$Obj$Public");
    let response = model
        .dispatch_authorized(&request, subject(), &policy)
        .unwrap();
    assert_eq!(
        decode_response(&response, TypeLimits::default())
            .unwrap()
            .1
            .description,
        TypeDescription::Boolean
    );
    assert_eq!(policy.seen.borrow().len(), 1);
    let request = type_request(b"MMXU1$ST$Obj");
    let policy = Policy {
        deny_parent: true,
        ..Policy::default()
    };
    metadata_error(
        &model
            .dispatch_authorized(&request, subject(), &policy)
            .unwrap(),
        81,
    );
    assert_eq!(policy.seen.borrow().len(), 1);
    metadata_error(
        &model
            .dispatch_authorized(
                &type_request(b"MMXU1$ST$Obj$Secret"),
                subject(),
                &Policy::default(),
            )
            .unwrap(),
        81,
    );
}
fn define_metadata_set(
    model: &mut FixedMmsModel,
    item: &str,
    access: Option<&AlternateAccess<'_>>,
) {
    model
        .data_sets_mut()
        .define_static_with_access(
            item.into(),
            vec![crate::data_set::DataSetMember::new("LD0/MMXU1$ST$Obj".into(), access).unwrap()],
        )
        .unwrap();
}
pub(super) fn set_request(item: &[u8]) -> Vec<u8> {
    let mut request = Vec::new();
    encode_get_named_variable_list_attributes_request(82, name(item), &mut request).unwrap();
    request
}
#[test]
fn named_set_metadata_requires_set_and_all_contributing_member_permissions() {
    let mut model = aggregate_model();
    define_metadata_set(&mut model, "LD0/MMXU1$all", None);
    let request = set_request(b"MMXU1$all");
    metadata_error(
        &model
            .dispatch_authorized(&request, subject(), &Policy::default())
            .unwrap(),
        82,
    );
    let policy = Policy {
        permit_secrets: true,
        ..Policy::default()
    };
    let response = model
        .dispatch_authorized(&request, subject(), &policy)
        .unwrap();
    let (id, attributes) =
        decode_get_named_variable_list_attributes_response_with_access(&response).unwrap();
    assert_eq!(id, 82);
    assert_eq!(attributes.variables.len(), 1);
    assert!(!attributes.deletable);
    assert_eq!(attributes.variables[0].name, name(b"MMXU1$ST$Obj"));
    assert!(attributes.variables[0].alternate_access.is_none());
    let policy = Policy {
        denied: Some("LD0/MMXU1$all"),
        permit_secrets: true,
        ..Policy::default()
    };
    metadata_error(
        &model
            .dispatch_authorized(&request, subject(), &policy)
            .unwrap(),
        82,
    );
    assert_eq!(*policy.seen.borrow(), vec!["$MMS/DataSet", "LD0/MMXU1$all"]);
    // Denial does not remove the definition or mutate its schema.
    assert!(
        decode_get_named_variable_list_attributes_response_with_access(
            &model.dispatch(&request).unwrap()
        )
        .is_ok()
    );
}
#[test]
fn selected_set_metadata_preserves_original_projection_and_excludes_denied_siblings() {
    let mut model = aggregate_model();
    let access = AlternateAccess::Path(vec![
        AlternateAccessStep::Component(b"Nested"),
        AlternateAccessStep::Component(b"Public"),
        AlternateAccessStep::Index(1),
    ]);
    define_metadata_set(&mut model, "LD0/MMXU1$selected", Some(&access));
    let request = set_request(b"MMXU1$selected");
    let policy = Policy::default();
    let response = model
        .dispatch_authorized(&request, subject(), &policy)
        .unwrap();
    let (_, attributes) =
        decode_get_named_variable_list_attributes_response_with_access(&response).unwrap();
    assert_eq!(attributes.variables[0].alternate_access, Some(access));
    assert_eq!(
        *policy.seen.borrow(),
        vec![
            "$MMS/DataSet",
            "LD0/MMXU1$selected",
            "LD0/MMXU1$ST$Obj",
            "LD0/MMXU1$ST$Obj$Nested$Public"
        ]
    );
    let policy = Policy {
        deny_parent: true,
        ..Policy::default()
    };
    metadata_error(
        &model
            .dispatch_authorized(&request, subject(), &policy)
            .unwrap(),
        82,
    );
    // Dataset permission is checked before revealing whether a named set exists.
    let request = set_request(b"MMXU1$missing");
    let policy = Policy {
        denied: Some("LD0/MMXU1$missing"),
        ..Policy::default()
    };
    metadata_error(
        &model
            .dispatch_authorized(&request, subject(), &policy)
            .unwrap(),
        82,
    );
}

#[test]
fn association_owned_set_metadata_remains_isolated_and_deletable_after_checks() {
    let mut model = aggregate_model();
    let owner = subject();
    model
        .data_sets_mut()
        .define_dynamic_with_access(
            owner.association,
            "$AA/events".into(),
            vec![
                crate::data_set::DataSetMember::new(
                    "LD0/MMXU1$ST$Obj".into(),
                    Some(&AlternateAccess::Component(b"Public")),
                )
                .unwrap(),
            ],
        )
        .unwrap();
    let mut request = Vec::new();
    encode_get_named_variable_list_attributes_request(
        83,
        ObjectName::AssociationSpecific(b"events"),
        &mut request,
    )
    .unwrap();
    let policy = Policy::default();
    let response = model.dispatch_authorized(&request, owner, &policy).unwrap();
    assert!(
        decode_get_named_variable_list_attributes_response_with_access(&response)
            .unwrap()
            .1
            .deletable
    );
    let other = AuthorizationSubject {
        association: AssociationId(owner.association.0 + 1),
        ..owner
    };
    let response = model.dispatch_authorized(&request, other, &policy).unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
    assert_eq!(error.invoke_id, 83);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 2);
    let denied = Policy {
        denied: Some("$AA/events"),
        ..Policy::default()
    };
    metadata_error(
        &model.dispatch_authorized(&request, owner, &denied).unwrap(),
        83,
    );
    let response = model.dispatch_authorized(&request, owner, &policy).unwrap();
    assert!(
        decode_get_named_variable_list_attributes_response_with_access(&response)
            .unwrap()
            .1
            .deletable
    );
    model
        .data_sets_mut()
        .define_dynamic_with_access(
            other.association,
            "$AA/events".into(),
            vec![
                crate::data_set::DataSetMember::new(
                    "LD0/MMXU1$ST$Obj".into(),
                    Some(&AlternateAccess::Component(b"Public")),
                )
                .unwrap(),
            ],
        )
        .unwrap();
    model.disconnect(owner.association);
    let response = model.dispatch_authorized(&request, owner, &policy).unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
    assert_eq!(error.invoke_id, 83);
    assert_eq!(error.service_error.error_class.value, 2);
    let response = model.dispatch_authorized(&request, other, &policy).unwrap();
    assert!(
        decode_get_named_variable_list_attributes_response_with_access(&response)
            .unwrap()
            .1
            .deletable
    );
}

#[test]
#[allow(clippy::similar_names, reason = "Names follow the protocol fields")]
fn scl_role_refresh_and_revocation() {
    let mut model = aggregate_model();
    let list = "LD0/MMXU1$events";
    let parent = "LD0/MMXU1$ST$Obj";
    let leaf = "LD0/MMXU1$ST$Obj$Public";
    let selector = AlternateAccess::Component(b"Public");
    model
        .data_sets_mut()
        .define_static_with_access(
            list.into(),
            vec![crate::data_set::DataSetMember::new(parent.into(), Some(&selector)).unwrap()],
        )
        .unwrap();
    let mut policy = model.scl_role_policy("operator").unwrap();
    let names = [parent, leaf, list];
    for (revision, count) in [(1, 3), (2, 1), (3, 0), (4, 3)] {
        assert!(policy.replace(revision, &names[..count], &[]));
        assert!(!policy.replace(revision, &[], &[]));
        assert!(!policy.replace(revision + 1, &["LD0/MMXU1$ST$Obj$missing"], &[]));
        assert!(!policy.allows("observer", AuthorizedService::Read, leaf));
        assert!(!policy.allows("operator", AuthorizedService::Write, leaf));
        let auth = policy.for_association(subject().association, "operator");
        let direct = wire_read(&mut model, selected(Some(selector.clone())), &auth);
        let named = wire_read(
            &mut model,
            VariableAccess::VariableListName(name(b"MMXU1$events")),
            &auth,
        );
        if count == 3 {
            assert_eq!(
                results(&direct),
                [AccessResult::Success(Data::Boolean(false))]
            );
            assert_eq!(results(&named), results(&direct));
        } else {
            assert_eq!(
                results(&direct),
                [AccessResult::Failure(OBJECT_ACCESS_DENIED)]
            );
            let err = openiec61850_mms::error_pdu::decode_confirmed_error(&named).unwrap();
            assert_eq!(
                (
                    err.service_error.error_class.class,
                    err.service_error.error_class.value
                ),
                (7, 3)
            );
        }
    }
}
