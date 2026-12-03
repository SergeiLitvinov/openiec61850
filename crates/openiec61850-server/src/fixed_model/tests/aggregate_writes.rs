//! Aggregate mutation contracts; included in the next combined regression run.
use super::aggregate_authorization::aggregate_model;
use super::*;
use crate::authorization::{AuthorizationDecision, AuthorizationDenyReason, AuthorizationRequest};
use openiec61850_mms::variable_access::AlternateAccessBranch;
fn spec<'a>(item: &'a [u8], access: Option<AlternateAccess<'a>>) -> VariableSpecification<'a> {
    VariableSpecification {
        name: super::name(item),
        alternate_access: access,
    }
}
fn root(access: Option<AlternateAccess<'_>>) -> VariableSpecification<'_> {
    spec(b"MMXU1$ST$Obj", access)
}
fn snapshot(model: &FixedMmsModel) -> Vec<u8> {
    let AccessResult::Success(value) = model.read_local(&root(None)) else {
        panic!("aggregate missing")
    };
    let mut bytes = Vec::new();
    encode_data(&value, &mut bytes).unwrap();
    bytes
}
fn proposed() -> Data<'static> {
    Data::Structure(vec![
        Data::Boolean(true),
        Data::Unsigned(7),
        Data::Structure(vec![
            Data::Array(vec![
                Data::Unsigned(4),
                Data::Unsigned(5),
                Data::Unsigned(6),
            ]),
            Data::Boolean(false),
        ]),
    ])
}
fn array_path(index: u32) -> Vec<AlternateAccessStep<'static>> {
    vec![
        AlternateAccessStep::Component(b"Nested"),
        AlternateAccessStep::Component(b"Public"),
        AlternateAccessStep::Index(index),
    ]
}
#[test]
fn whole_and_subtree_writes_update_the_original_flattened_store() {
    let mut model = aggregate_model();
    assert_eq!(
        model.update_local(&root(None), &proposed()).unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Secret", None)),
        AccessResult::Success(Data::Unsigned(7))
    );
    assert_eq!(
        model.read_local(&root(None)),
        AccessResult::Success(proposed())
    );
    assert_eq!(
        model
            .update_local(
                &root(Some(AlternateAccess::Component(b"Nested"))),
                &Data::Structure(vec![
                    Data::Array(vec![
                        Data::Unsigned(8),
                        Data::Unsigned(9),
                        Data::Unsigned(10)
                    ]),
                    Data::Boolean(true),
                ])
            )
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Public", None)),
        AccessResult::Success(Data::Boolean(true))
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Nested$Secret", None)),
        AccessResult::Success(Data::Boolean(true))
    );
}
#[test]
fn late_type_failure_and_invalid_paths_preserve_every_contributor() {
    let mut model = aggregate_model();
    let before = snapshot(&model);
    let mut invalid = proposed();
    let Data::Structure(values) = &mut invalid else {
        unreachable!()
    };
    values[2] = Data::Structure(vec![
        Data::Array(vec![
            Data::Unsigned(4),
            Data::Unsigned(5),
            Data::Unsigned(6),
        ]),
        Data::Unsigned(9),
    ]);
    assert_eq!(
        model.update_local(&root(None), &invalid).unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    for access in [
        AlternateAccess::Component(b"Absent"),
        AlternateAccess::Index(0),
        AlternateAccess::Path(array_path(99)),
    ] {
        assert_eq!(
            model
                .update_local(&root(Some(access)), &Data::Unsigned(9))
                .unwrap(),
            WriteResult::Failure(TYPE_INCONSISTENT)
        );
        assert_eq!(snapshot(&model), before);
    }
}
#[test]
fn nested_array_selections_and_opt_in_disjoint_branches_preserve_siblings() {
    let mut model = aggregate_model();
    assert_eq!(
        model
            .update_local(
                &root(Some(AlternateAccess::Path(array_path(1)))),
                &Data::Unsigned(9)
            )
            .unwrap(),
        WriteResult::Success
    );
    let branches = AlternateAccess::Branches(vec![
        AlternateAccessBranch::Unnamed(array_path(0)),
        AlternateAccessBranch::Named {
            component_name: b"last",
            path: array_path(2),
        },
    ]);
    let value = Data::Structure(vec![Data::Unsigned(7), Data::Unsigned(8)]);
    assert_eq!(
        model
            .update_local(&root(Some(branches.clone())), &value)
            .unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
    assert_eq!(
        model.update_local(&root(Some(branches)), &value).unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Nested$Public", None)),
        AccessResult::Success(Data::Array(vec![
            Data::Unsigned(7),
            Data::Unsigned(9),
            Data::Unsigned(8)
        ]))
    );
    let before = snapshot(&model);
    let overlapping = AlternateAccess::Branches(vec![
        AlternateAccessBranch::Unnamed(array_path(0)),
        AlternateAccessBranch::Unnamed(array_path(0)),
    ]);
    assert_eq!(
        model
            .update_local(&root(Some(overlapping)), &value)
            .unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    assert_eq!(snapshot(&model), before);
}
struct Policy;
impl AuthorizationPolicy for Policy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        assert_eq!(request.service, AuthorizedService::Write);
        if request.object_reference.ends_with("Secret") {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        } else {
            AuthorizationDecision::Permit
        }
    }
}
fn remote(model: &mut FixedMmsModel, access: VariableAccess<'_>, value: Data<'_>) -> WriteResult {
    let mut bytes = Vec::new();
    encode_write_request_with_limits(
        91,
        &WriteRequest {
            variables: access,
            values: vec![value],
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let response = model
        .dispatch_authorized(&bytes, subject(), &Policy)
        .unwrap();
    let (id, results) =
        decode_write_response_with_limits(&response, VariableAccessLimits::default()).unwrap();
    assert_eq!(id, 91);
    results[0]
}
#[test]
fn remote_whole_denial_is_atomic_and_selected_public_write_excludes_denied_siblings() {
    let mut model = aggregate_model();
    let before = snapshot(&model);
    assert_eq!(
        remote(
            &mut model,
            VariableAccess::ListOfVariableSpecifications(vec![root(None)]),
            proposed()
        ),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(snapshot(&model), before);
    let access = || {
        VariableAccess::ListOfVariableSpecifications(vec![root(Some(AlternateAccess::Path(
            array_path(1),
        )))])
    };
    assert_eq!(
        remote(&mut model, access(), Data::Unsigned(9)),
        WriteResult::Success
    );
    model
        .set_remote_writable(super::name(b"MMXU1$ST$Obj$Nested$Public"), false)
        .unwrap();
    let before = snapshot(&model);
    assert_eq!(
        remote(&mut model, access(), Data::Unsigned(10)),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(snapshot(&model), before);
    // Trusted updates retain their existing right to change read-only process values.
    assert_eq!(
        model
            .update_local(
                &root(Some(AlternateAccess::Path(array_path(1)))),
                &Data::Unsigned(10)
            )
            .unwrap(),
        WriteResult::Success
    );
}
#[test]
fn named_set_cannot_launder_aggregate_write_permission() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static("LD0/events".into(), vec!["LD0/MMXU1$ST$Obj".into()])
        .unwrap();
    let before = snapshot(&model);
    assert_eq!(
        remote(
            &mut model,
            VariableAccess::VariableListName(super::name(b"events")),
            proposed()
        ),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(snapshot(&model), before);
}
#[test]
fn mixed_trusted_batches_commit_final_state_once_and_roll_back_late_failures() {
    let mut model = aggregate_model();
    let before = snapshot(&model);
    let original_limit = model.max_variables;
    model.max_variables = 4;
    assert!(matches!(
        model.update_batch(&[
            (root(None), proposed()),
            (spec(b"MMXU1$ST$Obj$Public", None), Data::Boolean(false)),
        ]),
        Err(FixedModelError::ResourceLimit("expanded update batch"))
    ));
    assert_eq!(snapshot(&model), before);
    model.max_variables = original_limit;
    assert!(
        model
            .update_batch(&[
                (root(None), proposed()),
                (spec(b"MMXU1$ST$Obj$Public", None), Data::Unsigned(9))
            ])
            .is_err()
    );
    assert_eq!(snapshot(&model), before);
    model
        .update_batch(&[
            (root(None), proposed()),
            (spec(b"MMXU1$ST$Obj$Public", None), Data::Boolean(false)),
        ])
        .unwrap();
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Public", None)),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Secret", None)),
        AccessResult::Success(Data::Unsigned(7))
    );
}
#[test]
fn aggregate_event_admission_failure_restores_values_report_and_log_history() {
    use super::process_events::{build, next_report, source};
    let mut model = build(&source("dchg=\"true\""));
    let selection = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: b"LLN0$ST$Mod",
        },
        alternate_access: None,
    };
    model.set_utc_time([0, 0, 0, 0, 0, 0, 0, 0x60]);
    assert!(
        model
            .update_local(&selection, &Data::Structure(vec![Data::Boolean(true)]))
            .is_err()
    );
    assert_eq!(
        model.read_local(&selection),
        AccessResult::Success(Data::Structure(vec![Data::Boolean(false)]))
    );
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        model
            .update_local(&selection, &Data::Structure(vec![Data::Boolean(true)]))
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(model.journals[0].store.entries().count(), 1);
}
#[test]
fn substitutions_remain_separate_from_physical_aggregate_writes() {
    let mut model = aggregate_model();
    let leaf = super::name(b"MMXU1$ST$Obj$Secret");
    model
        .set_substitution(leaf, Some(&Data::Unsigned(99)))
        .unwrap();
    assert_eq!(
        model.update_local(&root(None), &proposed()).unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Secret", None)),
        AccessResult::Success(Data::Unsigned(99))
    );
    model.set_substitution(leaf, None).unwrap();
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Secret", None)),
        AccessResult::Success(Data::Unsigned(7))
    );
}

#[test]
fn array_ranges_and_all_elements_keep_the_stored_array_shape() {
    let mut model = aggregate_model();
    let mut path = vec![
        AlternateAccessStep::Component(b"Nested"),
        AlternateAccessStep::Component(b"Public"),
    ];
    path.push(AlternateAccessStep::IndexRange {
        low_index: 1,
        number_of_elements: 2,
    });
    assert_eq!(
        model
            .update_local(
                &root(Some(AlternateAccess::Path(path))),
                &Data::Array(vec![Data::Unsigned(8), Data::Unsigned(9)])
            )
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"MMXU1$ST$Obj$Nested$Public", None)),
        AccessResult::Success(Data::Array(vec![
            Data::Unsigned(1),
            Data::Unsigned(8),
            Data::Unsigned(9)
        ]))
    );
    let path = vec![
        AlternateAccessStep::Component(b"Nested"),
        AlternateAccessStep::Component(b"Public"),
        AlternateAccessStep::AllElements,
    ];
    assert_eq!(
        model
            .update_local(
                &root(Some(AlternateAccess::Path(path))),
                &Data::Array(vec![
                    Data::Unsigned(2),
                    Data::Unsigned(3),
                    Data::Unsigned(4)
                ])
            )
            .unwrap(),
        WriteResult::Success
    );
}
#[test]
fn whole_configuration_view_cannot_bypass_sgcb_but_can_select_an_ordinary_sibling() {
    use openiec61850_mms::variable_access::type_description::TypeDescription;
    let mut model = aggregate_model();
    for item in [&b"LLN0$CF$ordinary"[..], &b"LLN0$CF$SGCB$ActSG"[..]] {
        let mut bytes = Vec::new();
        encode_data(&Data::Boolean(false), &mut bytes).unwrap();
        model
            .add_variable(
                FixedVariable {
                    domain: b"LD0".to_vec(),
                    item: item.to_vec(),
                    encoded_value: bytes,
                },
                TypeDescription::Boolean,
            )
            .unwrap();
    }
    let parent = spec(b"LLN0$CF", None);
    assert_eq!(
        model
            .update_local(
                &parent,
                &Data::Structure(vec![
                    Data::Boolean(true),
                    Data::Structure(vec![Data::Boolean(true)])
                ])
            )
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$CF$ordinary", None)),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        model
            .update_local(
                &spec(b"LLN0$CF", Some(AlternateAccess::Component(b"ordinary"))),
                &Data::Boolean(true)
            )
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$CF$SGCB$ActSG", None)),
        AccessResult::Success(Data::Boolean(false))
    );
}
