//! Original local lifecycle regressions; no normative conformance claim.
use super::*;
use crate::fixed_model::{FixedModelLimits, FixedVariable};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::type_description::TypeComponent;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const OWNER: AssociationId = AssociationId(41);

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fixture verifies policy checks and observable SBO lifecycle"
)]
fn sbo_selection_and_read_response_share_one_policy_decision() {
    use crate::authorization::{
        AuthenticationEvidence, AuthorizationDecision, AuthorizationDenyReason,
        AuthorizationPolicy, AuthorizationRequest, AuthorizationSubject,
    };
    use core::cell::Cell;
    use openiec61850_mms::variable_access::{
        ReadRequest, decode_read_response, encode_read_request,
    };

    struct Once(Cell<usize>);
    impl AuthorizationPolicy for Once {
        fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
            assert_eq!(request.service, AuthorizedService::Control);
            assert_eq!(request.object_reference, "LD/LLN0$CO$Pos$SBO");
            let count = self.0.get();
            self.0.set(count + 1);
            if count == 0 {
                AuthorizationDecision::Permit
            } else {
                AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
            }
        }
    }
    let (mut model, _) = model(ControlModel::SelectBeforeOperate);
    let mut request = Vec::new();
    encode_read_request(
        1,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![spec(b"LLN0$CO$Pos$SBO").name]),
        },
        &mut request,
    )
    .unwrap();
    let subject = AuthorizationSubject {
        association: OWNER,
        principal: None,
        evidence: AuthenticationEvidence {
            acse: false,
            tls: false,
        },
    };
    let policy = Once(Cell::new(0));
    assert!(
        model
            .dispatch_authorized_with_response_limit(&request, subject, &policy, 1)
            .is_err()
    );
    assert_eq!(policy.0.get(), 1);
    assert!(
        model
            .dispatch_association_with_response_limit(&request, OWNER, 1)
            .is_err()
    );
    assert!(matches!(model.controls[0].core.state(), ControlState::Idle));
    assert_eq!(
        model.read_local(&spec(b"LLN0$CO$Pos$SBO")),
        AccessResult::Success(Data::VisibleString(b""))
    );
    let policy = Once(Cell::new(0));
    let response = model
        .dispatch_authorized(&request, subject, &policy)
        .unwrap();
    assert_eq!(policy.0.get(), 1);
    assert_eq!(
        decode_read_response(&response).unwrap().1.results,
        [AccessResult::Success(Data::VisibleString(
            b"LD/LLN0$CO$Pos$SBO"
        ))]
    );
    assert!(matches!(
        model.controls[0].core.state(),
        ControlState::Selected { owner: OWNER, .. }
    ));
    let foreign = AssociationId(OWNER.0 + 1);
    let response = model.dispatch_association(&request, foreign).unwrap();
    assert_eq!(
        decode_read_response(&response).unwrap().1.results,
        [AccessResult::Success(Data::VisibleString(b""))]
    );
    let aggregate = VariableSpecification {
        alternate_access: Some(
            openiec61850_mms::variable_access::AlternateAccess::Component(b"SBO"),
        ),
        ..spec(b"LLN0$CO$Pos")
    };
    assert_eq!(
        model.read_specification_for(&aggregate, foreign),
        AccessResult::Success(Data::VisibleString(b""))
    );
    assert_eq!(
        model.read_specification_for(&aggregate, OWNER),
        AccessResult::Success(Data::VisibleString(b"LD/LLN0$CO$Pos$SBO"))
    );
    let ControlState::Selected { deadline, .. } = model.controls[0].core.state() else {
        panic!("selection must survive the foreign read");
    };
    model.set_time(deadline);
    assert_eq!(
        model.read_specification_for(&aggregate, OWNER),
        AccessResult::Success(Data::VisibleString(b""))
    );
}

#[test]
fn attaching_control_refuses_existing_substitution_and_can_retry_after_clear() {
    let (mut model, _) = model(ControlModel::Direct);
    model.controls.clear();
    let field = spec(b"LLN0$CF$Pos$ctlModel");
    model
        .set_substitution(field.name, Some(&Data::Integer(4)))
        .unwrap();
    let attach = |model: &mut FixedMmsModel| {
        model.attach_control(
            b"LD",
            b"LLN0$CO$Pos",
            ControlPolicy {
                model: ControlModel::Direct,
                ..ControlPolicy::default()
            },
            Box::new(|_: ControlOperation<'_>| Ok::<(), u16>(())),
        )
    };
    assert!(matches!(
        attach(&mut model),
        Err(FixedModelError::AccessDenied)
    ));
    assert!(model.controls.is_empty());
    assert_eq!(
        model.read_local(&field),
        AccessResult::Success(Data::Integer(4))
    );
    model.set_substitution(field.name, None).unwrap();
    attach(&mut model).unwrap();
    assert_eq!(
        model.read_local(&field),
        AccessResult::Success(Data::Integer(1))
    );
}

#[test]
fn process_writes_and_substitution_cannot_change_an_attached_control_model() {
    let (mut model, calls) = model(ControlModel::SelectBeforeOperateEnhanced);
    assert_eq!(
        model
            .update_local(
                &spec(b"LLN0$CF$Pos"),
                &Data::Structure(vec![Data::Integer(1)]),
            )
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    let field = spec(b"LLN0$CF$Pos$ctlModel");
    assert_eq!(
        model.update_local(&field, &Data::Integer(1)).unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert!(matches!(
        model.set_substitution(field.name, Some(&Data::Integer(1))),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(
        model.read_local(&spec(b"LLN0$CF$Pos$ctlModel")),
        AccessResult::Success(Data::Integer(4))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn selected_operate_runs_control_handler_but_partial_command_is_denied() {
    use crate::authorization::AuthorizationPolicy;
    use openiec61850_mms::variable_access::{
        AlternateAccess, AlternateAccessBranch, AlternateAccessStep,
    };

    let (mut model, calls) = model(ControlModel::Direct);
    let partial = VariableSpecification {
        alternate_access: Some(AlternateAccess::Path(vec![
            AlternateAccessStep::Component(b"Oper"),
            AlternateAccessStep::Component(b"ctlVal"),
        ])),
        ..spec(b"LLN0$CO$Pos")
    };
    assert_eq!(
        model
            .write_remote_guarded::<dyn AuthorizationPolicy>(
                &partial,
                &Data::Boolean(true),
                OWNER,
                None
            )
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let selected = VariableSpecification {
        alternate_access: Some(AlternateAccess::Component(b"Oper")),
        ..spec(b"LLN0$CO$Pos")
    };
    assert_eq!(
        model
            .write_remote_guarded::<dyn AuthorizationPolicy>(
                &selected,
                &command(1, false),
                OWNER,
                None
            )
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let branch = |name, field| AlternateAccessBranch::Named {
        component_name: name,
        path: vec![AlternateAccessStep::Component(field)],
    };
    let oper = branch(b"operation", b"Oper");
    let cancel = branch(b"cancellation", b"Cancel");
    let request = |branches| VariableSpecification {
        alternate_access: Some(AlternateAccess::Branches(branches)),
        ..spec(b"LLN0$CO$Pos")
    };
    let write = |model: &mut FixedMmsModel, selection, value| {
        model
            .write_remote_guarded::<dyn AuthorizationPolicy>(&selection, &value, OWNER, None)
            .unwrap()
    };
    let wrapped = Data::Structure(vec![command(2, false)]);
    assert_eq!(
        write(&mut model, request(vec![oper.clone()]), wrapped.clone()),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    model.set_branch_access_policy(crate::fixed_model::BranchAccessPolicy::OrderedStructure);
    let original = model.read_local(&spec(b"LLN0$CO$Pos$Oper"));
    assert_eq!(original, AccessResult::Success(command(1, false)));
    assert_eq!(
        write(&mut model, request(vec![oper.clone()]), command(2, false)),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    assert_eq!(
        write(
            &mut model,
            request(vec![oper.clone(), cancel]),
            Data::Structure(vec![command(2, false), command(2, false)]),
        ),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$CO$Pos$Oper")),
        AccessResult::Success(command(1, false))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        write(&mut model, request(vec![oper]), wrapped),
        WriteResult::Success
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

fn spec(item: &[u8]) -> VariableSpecification<'_> {
    VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: item,
        },
        alternate_access: None,
    }
}
pub(in crate::fixed_model) fn command(number: u8, scheduled: bool) -> Data<'static> {
    Data::Structure(vec![
        Data::Boolean(true),
        Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")]),
        Data::Unsigned(u64::from(number)),
        Data::Boolean(false),
        Data::UtcTime(&[0; 8]),
        Data::UtcTime(if scheduled {
            &[0, 0, 0, 2, 0, 0, 0, 0]
        } else {
            &[0; 8]
        }),
    ])
}
pub(crate) fn model(mode: ControlModel) -> (FixedMmsModel, Arc<AtomicUsize>) {
    model_policy(mode, true)
}

#[cfg(feature = "std")]
pub(crate) fn reattached_control_model() -> (FixedMmsModel, Arc<AtomicUsize>) {
    let mode = ControlModel::SelectBeforeOperateEnhanced;
    let (mut model, old_calls) = model(mode);
    let fields = model
        .variables
        .iter()
        .zip(&model.variable_types)
        .map(|(variable, kind)| (variable.clone(), kind.clone().unwrap()))
        .collect();
    model.remove_controls(&[spec(b"LLN0$CO$Pos").name]).unwrap();
    model.add_variables(fields).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    model
        .attach_control(
            b"LD",
            b"LLN0$CO$Pos",
            ControlPolicy {
                model: mode,
                ..ControlPolicy::default()
            },
            Box::new(move |_: ControlOperation<'_>| {
                assert_eq!(old_calls.load(Ordering::SeqCst), 0);
                seen.fetch_add(1, Ordering::SeqCst);
                Ok::<(), u16>(())
            }),
        )
        .unwrap();
    (model, calls)
}
fn model_policy(
    mode: ControlModel,
    cancel_scheduled_on_disconnect: bool,
) -> (FixedMmsModel, Arc<AtomicUsize>) {
    let field = |name: &[u8], description| TypeComponent {
        name: Some(name.to_vec()),
        description,
    };
    let schema = TypeDescription::Structure(vec![
        field(b"ctlVal", TypeDescription::Boolean),
        field(
            b"origin",
            TypeDescription::Structure(vec![
                field(b"orCat", TypeDescription::Integer(8)),
                field(b"orIdent", TypeDescription::OctetString(-64)),
            ]),
        ),
        field(b"ctlNum", TypeDescription::Unsigned(8)),
        field(b"Test", TypeDescription::Boolean),
        field(b"T", TypeDescription::UtcTime),
        field(b"operTm", TypeDescription::UtcTime),
    ]);
    let mut model =
        FixedMmsModel::new_variables(b"test", b"test", b"1", vec![], FixedModelLimits::default())
            .unwrap();
    let mut add = |item: &[u8], value: Data<'_>, description| {
        let mut encoded_value = Vec::new();
        encode_data(&value, &mut encoded_value).unwrap();
        model
            .add_variable(
                FixedVariable {
                    domain: b"LD".to_vec(),
                    item: item.to_vec(),
                    encoded_value,
                },
                description,
            )
            .unwrap();
    };
    for item in [
        b"LLN0$CO$Pos$Oper".as_slice(),
        b"LLN0$CO$Pos$SBOw",
        b"LLN0$CO$Pos$Cancel",
    ] {
        add(item, command(0, false), schema.clone());
    }
    add(
        b"LLN0$CO$Pos$SBO",
        Data::VisibleString(b""),
        TypeDescription::VisibleString(-128),
    );
    let number = match mode {
        ControlModel::Direct => 1,
        ControlModel::SelectBeforeOperate => 2,
        ControlModel::DirectEnhanced => 3,
        ControlModel::SelectBeforeOperateEnhanced => 4,
    };
    add(
        b"LLN0$CF$Pos$ctlModel",
        Data::Integer(number),
        TypeDescription::Integer(8),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    model
        .attach_control(
            b"LD",
            b"LLN0$CO$Pos",
            ControlPolicy {
                model: mode,
                cancel_scheduled_on_disconnect,
                ..ControlPolicy::default()
            },
            Box::new(move |_: ControlOperation<'_>| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok::<(), u16>(())
            }),
        )
        .unwrap();
    model.set_utc_time([0, 0, 0, 1, 0, 0, 0, 0]);
    (model, calls)
}
pub(in crate::fixed_model) fn operate(model: &mut FixedMmsModel, number: u8, scheduled: bool) {
    match model.controls[0].model {
        ControlModel::SelectBeforeOperate => {
            model.controls[0].core.select(OWNER, model.now).unwrap();
        }
        ControlModel::SelectBeforeOperateEnhanced => {
            assert_eq!(
                model
                    .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(number, false), OWNER)
                    .unwrap()
                    .unwrap(),
                WriteResult::Success
            );
        }
        _ => {}
    }
    assert_eq!(
        model
            .write_control(
                &spec(b"LLN0$CO$Pos$Oper"),
                &command(number, scheduled),
                OWNER
            )
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
}

#[test]
fn expired_selection_is_reported_before_invalid_activation_time() {
    for mode in [
        ControlModel::SelectBeforeOperate,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, calls) = model(mode);
        if mode == ControlModel::SelectBeforeOperateEnhanced {
            assert_eq!(
                model
                    .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(1, false), OWNER)
                    .unwrap()
                    .unwrap(),
                WriteResult::Success
            );
        } else {
            model.controls[0].core.select(OWNER, 0).unwrap();
        }
        let ControlState::Selected { deadline, .. } = model.controls[0].core.state() else {
            panic!("expected a live selection");
        };
        model.set_time(deadline);
        model.set_utc_time([0, 0, 0, 3, 0, 0, 0, 0]);
        assert_eq!(
            model
                .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, true), OWNER)
                .unwrap()
                .unwrap(),
            WriteResult::Failure(OBJECT_ACCESS_DENIED)
        );
        diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 18);
        assert_eq!(model.controls[0].core.state(), ControlState::Idle);
        assert!(model.controls[0].selected.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn completed_normal_command_does_not_poison_next_sbo_cancel() {
    for scheduled in [false, true] {
        let (mut model, calls) = model(ControlModel::SelectBeforeOperate);
        operate(&mut model, 1, scheduled);
        if scheduled {
            assert!(model.controls[0].accepted.is_some());
            model.set_time(1000);
            assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(model.controls[0].accepted.is_none());
        model.controls[0].core.select(OWNER, model.now).unwrap();
        assert_eq!(
            model
                .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(2, false), OWNER)
                .unwrap()
                .unwrap(),
            WriteResult::Success
        );
        assert_eq!(
            model.controls[0].core.state(),
            crate::control::ControlState::Idle
        );
    }
}

#[test]
fn all_models_preserve_scheduled_owner_until_cancel_and_never_actuate_after_cancel() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};

    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, calls) = model(mode);
        model
            .enable_service_tracking(ServiceTrackingLimits::default())
            .unwrap();
        operate(&mut model, 1, true);
        assert_eq!(
            model
                .write_control(
                    &spec(b"LLN0$CO$Pos$Cancel"),
                    &command(1, true),
                    AssociationId(42)
                )
                .unwrap()
                .unwrap(),
            WriteResult::Failure(OBJECT_ACCESS_DENIED)
        );
        assert!(model.controls[0].accepted.is_some());
        diagnostic(
            &mut model,
            AssociationId(42),
            b"LD/LLN0$CO$Pos$Cancel",
            1,
            27,
        );
        assert_eq!(
            model
                .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(2, true), OWNER)
                .unwrap()
                .unwrap(),
            WriteResult::Failure(OBJECT_ACCESS_DENIED)
        );
        diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Cancel", 2, 26);
        assert_eq!(
            model
                .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(1, true), OWNER)
                .unwrap()
                .unwrap(),
            WriteResult::Success
        );
        model.set_time(2000);
        assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(model.controls[0].accepted.is_none());
        model.disconnect(OWNER);
        let records = model.service_tracking().unwrap().query(0, None, 4).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].association, OWNER);
        assert_eq!(records[0].service, TrackedService::Control);
        assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
        assert_eq!(
            records[0].result,
            ServiceResult::Failure {
                error_class: 10,
                error_code: 0,
            }
        );
    }
}

#[test]
fn enhanced_commands_keep_context_until_explicit_termination() {
    for mode in [
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        for scheduled in [false, true] {
            let (mut model, calls) = model(mode);
            operate(&mut model, 1, scheduled);
            if scheduled {
                model.set_time(1000);
                assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(model.controls[0].accepted.is_some());
            model
                .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
                .unwrap();
            assert!(model.controls[0].accepted.is_none());
            let bytes = model.control_output(OWNER, &mut |_, _| true).unwrap();
            let report =
                openiec61850_mms::variable_access::information_report::decode_information_report(
                    &bytes,
                    InformationReportLimits::default(),
                )
                .unwrap();
            assert_eq!(report.results, [AccessResult::Success(command(1, false))]);
            assert_eq!(
                model.read_local(&spec(b"LLN0$CO$Pos$Oper")),
                AccessResult::Success(command(1, scheduled))
            );
            assert!(model.control_output_queued(OWNER));
            assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        }
    }
}

#[test]
fn rejected_enhanced_operation_consumes_selection_and_reports_failure_once() {
    let (mut model, _) = model(ControlModel::SelectBeforeOperateEnhanced);
    model.controls[0].handler = Box::new(|_: ControlOperation<'_>| Err(7_u16));
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.controls[0].core.state(),
        crate::control::ControlState::Idle
    );
    assert!(model.controls[0].selected.is_none());
    assert!(model.controls[0].accepted.is_none());
    let bytes = model.control_output(OWNER, &mut |_, _| true).unwrap();
    let report = openiec61850_mms::variable_access::information_report::decode_information_report(
        &bytes,
        InformationReportLimits::default(),
    )
    .unwrap();
    assert_eq!(
        report.variables,
        VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(b"LastApplError")])
    );
    let AccessResult::Success(Data::Structure(fields)) = &report.results[0] else {
        panic!("application error fields")
    };
    assert_eq!(fields.last(), Some(&Data::Integer(7)));
    assert!(model.control_output_queued(OWNER));
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
    model.controls[0].handler = Box::new(|_: ControlOperation<'_>| Ok::<(), u16>(()));
    operate(&mut model, 2, false);
    assert!(model.controls[0].accepted.is_some());
}

#[test]
fn disconnected_scheduled_commands_never_execute_on_a_new_association() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};

    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, calls) = model(mode);
        model
            .enable_service_tracking(ServiceTrackingLimits::default())
            .unwrap();
        operate(&mut model, 1, true);
        model.disconnect(AssociationId(42)); // unrelated disconnect must preserve ownership
        assert!(model.controls[0].accepted.is_some());
        model.disconnect(OWNER);
        model.disconnect(OWNER);
        let records = model.service_tracking().unwrap().query(0, None, 4).unwrap();
        let outcomes: Vec<_> = records
            .iter()
            .filter(|record| record.service == TrackedService::Control)
            .collect();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].association, OWNER);
        assert_eq!(outcomes[0].object_reference, "LD/LLN0$CO$Pos$Oper");
        assert_eq!(
            outcomes[0].result,
            ServiceResult::Failure {
                error_class: 10,
                error_code: 0,
            }
        );
        assert_eq!(
            model.controls[0].core.state(),
            crate::control::ControlState::Idle
        );
        assert!(model.controls[0].accepted.is_none());
        assert!(model.controls[0].selected.is_none());
        model.set_time(2000);
        for owner in [OWNER, AssociationId(42)] {
            assert!(model.control_output(owner, &mut |_, _| true).is_none());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        // The cancelled operation did not consume its sequence number.
        operate(&mut model, 1, false);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn disconnect_releases_enhanced_termination_and_pending_notification() {
    for mode in [
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        for completed in [false, true] {
            let (mut model, calls) = model(mode);
            operate(&mut model, 1, false);
            if completed {
                model
                    .complete_control(
                        "LD/LLN0$CO$Pos",
                        OWNER,
                        1,
                        CommandTermination::Failure {
                            additional_cause: 7,
                        },
                    )
                    .unwrap();
            }
            model.disconnect(OWNER);
            assert_eq!(
                model.controls[0].core.state(),
                crate::control::ControlState::Idle
            );
            assert!(model.controls[0].accepted.is_none());
            assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
            assert!(
                model
                    .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
                    .is_err()
            );
            // Disconnect cannot undo a physical operation that was already dispatched.
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            operate(&mut model, 2, false);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }
    }
}

fn diagnostic(
    model: &mut FixedMmsModel,
    owner: AssociationId,
    name: &[u8],
    number: u8,
    cause: u16,
) {
    diagnostic_with_echo(model, owner, name, number, cause, None);
}

fn diagnostic_with_echo(
    model: &mut FixedMmsModel,
    owner: AssociationId,
    name: &[u8],
    number: u8,
    cause: u16,
    scheduled: Option<bool>,
) {
    let bytes = model.control_output(owner, &mut |_, _| true).unwrap();
    let report = openiec61850_mms::variable_access::information_report::decode_information_report(
        &bytes,
        InformationReportLimits::default(),
    )
    .unwrap();
    let AccessResult::Success(Data::Structure(fields)) = &report.results[0] else {
        panic!("LastApplError structure")
    };
    let mut names = vec![ObjectName::VmdSpecific(b"LastApplError")];
    if let Some(scheduled) = scheduled {
        names.push(spec(b"LLN0$CO$Pos$Oper").name);
        assert_eq!(
            report.results[1],
            AccessResult::Success(command(number, scheduled))
        );
    }
    assert_eq!(report.results.len(), names.len());
    assert_eq!(report.variables, VariableAccess::ListOfVariables(names));
    assert_eq!(fields[0], Data::VisibleString(name));
    assert_eq!(
        fields[2],
        Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")])
    );
    assert_eq!(fields[3], Data::Unsigned(u64::from(number)));
    assert_eq!(fields[4], Data::Integer(i64::from(cause)));
    assert!(model.control_output_queued(owner));
}

#[test]
fn owner_oper_mismatch_releases_selection_but_foreign_sbow_does_not() {
    let (mut model, calls) = model(ControlModel::SelectBeforeOperateEnhanced);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 18);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(2, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 2, 26);
    assert_eq!(model.controls[0].core.state(), ControlState::Idle);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 18);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    let other = AssociationId(42);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(3, false), other)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    diagnostic(&mut model, other, b"LD/LLN0$CO$Pos$SBOw", 3, 27);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn early_cancel_diagnostic_does_not_block_or_replace_accepted_termination() {
    let (mut model, _) = model(ControlModel::DirectEnhanced);
    operate(&mut model, 1, false);
    let other = AssociationId(42);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(7, false), other)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    // A second diagnostic cannot overwrite the first one.
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(8, false), other)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    model
        .complete_control(
            "LD/LLN0$CO$Pos",
            OWNER,
            1,
            CommandTermination::Failure {
                additional_cause: 9,
            },
        )
        .unwrap();
    diagnostic_with_echo(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 9, Some(false));
    diagnostic(&mut model, other, b"LD/LLN0$CO$Pos$Cancel", 7, 12);
    assert!(model.control_output(other, &mut |_, _| true).is_none());
}

#[test]
fn detached_command_reports_busy_to_replacement_association() {
    let (mut model, calls) = model_policy(ControlModel::DirectEnhanced, false);
    operate(&mut model, 1, true);
    model.disconnect(OWNER);
    let replacement = AssociationId(42);
    model.set_utc_time([0, 0, 0, 3, 0, 0, 0, 0]);
    for (item, reference) in [
        (
            b"LLN0$CO$Pos$Oper".as_slice(),
            b"LD/LLN0$CO$Pos$Oper".as_slice(),
        ),
        (
            b"LLN0$CO$Pos$Cancel".as_slice(),
            b"LD/LLN0$CO$Pos$Cancel".as_slice(),
        ),
    ] {
        assert_eq!(
            model
                .write_control(&spec(item), &command(2, true), replacement)
                .unwrap()
                .unwrap(),
            WriteResult::Failure(OBJECT_ACCESS_DENIED)
        );
        diagnostic(&mut model, replacement, reference, 2, 12);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let event = model.poll_detached_control(1000).unwrap();
    assert_eq!((event.owner, event.number), (OWNER, 1));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(model.poll_detached_control(1001).is_none());
}

#[test]
fn repeated_sbow_preserves_original_command_and_deadline() {
    let (mut model, calls) = model(ControlModel::SelectBeforeOperateEnhanced);
    let select = spec(b"LLN0$CO$Pos$SBOw");
    assert_eq!(
        model
            .write_control(&select, &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    let deadline = model.controls[0].core.wake_at().unwrap();
    model.set_time(deadline - 1);
    assert_eq!(
        model
            .write_control(&select, &command(2, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$SBOw", 2, 19);
    assert_eq!(model.controls[0].core.wake_at(), Some(deadline));
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn sbow_reports_busy_while_previous_termination_is_pending() {
    let (mut model, calls) = model(ControlModel::SelectBeforeOperateEnhanced);
    operate(&mut model, 1, false);
    model
        .complete_control(
            "LD/LLN0$CO$Pos",
            OWNER,
            1,
            CommandTermination::Failure {
                additional_cause: 9,
            },
        )
        .unwrap();
    let other = AssociationId(42);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$SBOw"), &command(2, false), other)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    diagnostic(&mut model, other, b"LD/LLN0$CO$Pos$SBOw", 2, 12);
    diagnostic_with_echo(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 9, Some(false));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn oper_time_with_only_quality_bits_executes_immediately() {
    let (mut model, calls) = model(ControlModel::Direct);
    let Data::Structure(mut fields) = command(1, false) else {
        unreachable!()
    };
    *fields.last_mut().unwrap() = Data::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x40]);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &Data::Structure(fields), OWNER,)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn invalid_activation_time_reports_diagnostic_but_malformed_data_does_not() {
    let (mut model, calls) = model(ControlModel::Direct);
    model.set_utc_time([0, 0, 0, 3, 0, 0, 0, 0]);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(1, true), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 0);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &Data::Boolean(true), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn scheduled_terminal_audit_waits_for_enhanced_completion() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};
    for (mode, termination, expected) in [
        (ControlModel::Direct, None, ServiceResult::Success),
        (
            ControlModel::DirectEnhanced,
            Some(CommandTermination::Success),
            ServiceResult::Success,
        ),
        (
            ControlModel::DirectEnhanced,
            Some(CommandTermination::Failure {
                additional_cause: 11,
            }),
            ServiceResult::Failure {
                error_class: 7,
                error_code: 3,
            },
        ),
    ] {
        let (mut model, calls) = model(mode);
        model
            .enable_service_tracking(ServiceTrackingLimits::default())
            .unwrap();
        operate(&mut model, 1, true);
        model.set_time(1000);
        assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        if let Some(termination) = termination {
            assert_eq!(
                model.service_tracking().unwrap().query(0, None, 4).unwrap(),
                [] as [&crate::service_tracking::ServiceRecord; 0]
            );
            model
                .complete_control("LD/LLN0$CO$Pos", OWNER, 1, termination)
                .unwrap();
            assert!(
                model
                    .complete_control("LD/LLN0$CO$Pos", OWNER, 1, termination)
                    .is_err()
            );
        }
        let _ = model.control_output(OWNER, &mut |_, _| true);
        let records = model
            .service_tracking()
            .unwrap()
            .query(0, Some(OWNER), 4)
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
        assert_eq!(records[0].result, expected);
    }
}

#[test]
fn queued_control_output_checks_command_permission_before_disclosure() {
    let (mut model, _) = model(ControlModel::DirectEnhanced);
    let command_ref = "LD/LLN0$CO$Pos$Oper";
    operate(&mut model, 1, false);
    model
        .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
        .unwrap();
    assert!(
        model
            .control_output(OWNER, &mut |_, reference| reference != command_ref)
            .is_none()
    );
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());

    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(2, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED),
    );
    assert!(model.controls[0].rejection.is_some());
    assert!(
        model
            .control_output(OWNER, &mut |_, reference| {
                reference != "LD/LLN0$CO$Pos$Cancel"
            })
            .is_none()
    );
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
}

#[test]
fn scheduled_application_failure_preserves_another_requesters_pending_diagnostic() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    let (mut model, _) = model(ControlModel::DirectEnhanced);
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    model.controls[0].handler = Box::new(|_: ControlOperation<'_>| Err(11_u16));
    operate(&mut model, 1, true);
    let other = AssociationId(42);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(2, true), other)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    model.set_time(1000);
    diagnostic_with_echo(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 11, Some(true));
    diagnostic(&mut model, other, b"LD/LLN0$CO$Pos$Cancel", 2, 27);
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
    let records = model.service_tracking().unwrap().query(0, None, 4).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].association, OWNER);
    assert_eq!(records[0].service, TrackedService::Control);
    assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
}

#[test]
fn retained_commands_execute_once_only_through_explicit_polling() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, calls) = model_policy(mode, false);
        model
            .enable_service_tracking(ServiceTrackingLimits::default())
            .unwrap();
        operate(&mut model, 1, true);
        assert!(model.poll_detached_control(0).is_none()); // still connected
        model.disconnect(OWNER);
        assert!(model.controls[0].detached);
        assert!(model.poll_detached_control(999).is_none());
        model.set_time(1000);
        assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        assert!(
            model
                .control_output(AssociationId(42), &mut |_, _| true)
                .is_none()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let event = model.poll_detached_control(1000).unwrap();
        assert_eq!(event.reference, "LD/LLN0$CO$Pos");
        let debug = std::format!("{event:?}");
        assert!(debug.contains("number: 1"));
        assert!(!debug.contains(&event.reference));
        assert_eq!(event.owner, OWNER);
        assert_eq!(event.number, 1);
        let enhanced = matches!(
            mode,
            ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
        );
        assert_eq!(
            event.result.unwrap(),
            if enhanced {
                ControlOutcome::AwaitingTermination
            } else {
                ControlOutcome::Completed
            }
        );
        assert!(model.poll_detached_control(2000).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        if enhanced {
            assert_eq!(
                model.service_tracking().unwrap().query(0, None, 4).unwrap(),
                [] as [&crate::service_tracking::ServiceRecord; 0]
            );
            model.disconnect(OWNER); // repeated teardown cannot orphan pending completion
            assert!(
                model
                    .complete_control(
                        "LD/LLN0$CO$Pos",
                        AssociationId(42),
                        1,
                        CommandTermination::Success
                    )
                    .is_err()
            );
            assert!(
                model
                    .cancel_detached_control("LD/LLN0$CO$Pos", OWNER, 1)
                    .is_err()
            );
            model
                .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
                .unwrap();
            assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        }
        assert!(!model.controls[0].detached);
        let records = model.service_tracking().unwrap().query(0, None, 4).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].association, OWNER);
        assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
        assert_eq!(records[0].result, ServiceResult::Success);
        operate(&mut model, 2, false);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}

#[test]
fn retained_command_cancel_is_explicit_and_identity_checked() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    let (mut model, calls) = model_policy(ControlModel::DirectEnhanced, false);
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    operate(&mut model, 1, true);
    assert!(
        model
            .cancel_detached_control("LD/LLN0$CO$Pos", OWNER, 1)
            .is_err()
    );
    model.disconnect(OWNER);
    // Even an association-id reuse cannot remotely take over a retained command.
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Cancel"), &command(1, true), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert!(
        model
            .cancel_detached_control("LD/LLN0$CO$Pos", OWNER, 2)
            .is_err()
    );
    assert!(
        model
            .cancel_detached_control("LD/LLN0$CO$Pos", AssociationId(42), 1)
            .is_err()
    );
    model
        .cancel_detached_control("LD/LLN0$CO$Pos", OWNER, 1)
        .unwrap();
    assert!(
        model
            .cancel_detached_control("LD/LLN0$CO$Pos", OWNER, 1)
            .is_err()
    );
    assert!(model.poll_detached_control(2000).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let records = model.service_tracking().unwrap().query(0, None, 4).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].association, OWNER);
    assert_eq!(records[0].service, TrackedService::Control);
    assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 10,
            error_code: 0
        }
    );
}

#[test]
fn retained_handler_failure_is_returned_locally_and_releases_state() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};
    let (mut model, _) = model_policy(ControlModel::DirectEnhanced, false);
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    model.controls[0].handler = Box::new(|_: ControlOperation<'_>| Err(19_u16));
    operate(&mut model, 1, true);
    model.disconnect(OWNER);
    let event = model.poll_detached_control(1000).unwrap();
    assert!(matches!(
        event.result,
        Err(crate::control::ControlError::Application(19))
    ));
    assert!(model.controls[0].accepted.is_none());
    assert!(!model.controls[0].detached);
    assert!(model.poll_detached_control(1000).is_none());
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
    let records = model.service_tracking().unwrap().query(0, None, 4).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].association, OWNER);
    assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 7,
            error_code: 3
        }
    );
}

#[test]
fn authorization_revocation_cancels_instead_of_detaching_a_connected_command() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    for revoked in ["LD/LLN0$CO$Pos", "LD/LLN0$CO$Pos$Oper"] {
        let (mut model, calls) = model_policy(ControlModel::DirectEnhanced, false);
        model
            .enable_service_tracking(ServiceTrackingLimits::default())
            .unwrap();
        operate(&mut model, 1, true);
        model.set_time(1000);
        assert!(
            model
                .control_output(OWNER, &mut |_, reference| reference != revoked)
                .is_none()
        );
        assert!(matches!(model.controls[0].core.state(), ControlState::Idle));
        assert!(!model.controls[0].detached);
        model.disconnect(OWNER);
        assert!(model.poll_detached_control(2000).is_none());
        assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let records = model
            .service_tracking()
            .unwrap()
            .query(0, Some(OWNER), 4)
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].service, TrackedService::Control);
        assert_eq!(records[0].object_reference, "LD/LLN0$CO$Pos$Oper");
        assert_eq!(
            records[0].result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: 3
            }
        );
    }
}

#[test]
fn pending_own_rejection_does_not_delay_a_due_command_or_overwrite_its_failure() {
    let (mut model, calls) = model(ControlModel::DirectEnhanced);
    operate(&mut model, 1, true);
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Pos$Oper"), &command(2, false), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    model.set_time(1000);
    let first = model.control_output(OWNER, &mut |_, _| true).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Sending the same pending notification again cannot repeat application actuation.
    assert_eq!(
        model.control_output(OWNER, &mut |_, _| true).unwrap(),
        first
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    model
        .complete_control(
            "LD/LLN0$CO$Pos",
            OWNER,
            1,
            CommandTermination::Failure {
                additional_cause: 13,
            },
        )
        .unwrap();
    diagnostic(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 2, 12);
    diagnostic_with_echo(&mut model, OWNER, b"LD/LLN0$CO$Pos$Oper", 1, 13, Some(true));
}

fn add_other_control(model: &mut FixedMmsModel, calls: Arc<AtomicUsize>) {
    let variables: Vec<_> = model
        .variables
        .iter()
        .zip(&model.variable_types)
        .map(|(variable, schema)| {
            let mut variable = variable.clone();
            variable.item = String::from_utf8(variable.item)
                .unwrap()
                .replace("$Pos$", "$Other$")
                .into_bytes();
            (variable, schema.clone().unwrap())
        })
        .collect();
    for (variable, schema) in variables {
        model.add_variable(variable, schema).unwrap();
    }
    model
        .attach_control(
            b"LD",
            b"LLN0$CO$Other",
            ControlPolicy {
                model: ControlModel::DirectEnhanced,
                ..ControlPolicy::default()
            },
            Box::new(move |_: ControlOperation<'_>| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<(), u16>(())
            }),
        )
        .unwrap();
}

#[test]
fn first_objects_queued_completion_does_not_starve_later_due_objects() {
    let (mut model, _) = model(ControlModel::DirectEnhanced);
    let calls = Arc::new(AtomicUsize::new(0));
    add_other_control(&mut model, calls.clone());
    operate(&mut model, 1, false);
    model
        .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
        .unwrap();
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Other$Oper"), &command(2, true), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    model.set_time(999);
    assert!(model.control_output(OWNER, &mut |_, _| true).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    model.set_time(1000);
    assert!(model.control_output(OWNER, &mut |_, _| true).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    model
        .complete_control("LD/LLN0$CO$Other", OWNER, 2, CommandTermination::Success)
        .unwrap();
    assert!(model.control_output_queued(OWNER));
    assert!(model.control_output(OWNER, &mut |_, _| true).is_some());
    assert!(model.control_output_queued(OWNER));
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn control_notification_survives_peer_pdu_refusal_and_exact_limit_retry() {
    let (mut model, calls) = model(ControlModel::DirectEnhanced);
    operate(&mut model, 1, false);
    model
        .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
        .unwrap();
    let expected = model
        .poll_report(OWNER, 0, usize::MAX, |_, _| true)
        .unwrap()
        .unwrap();
    assert!(matches!(
        model.poll_report(OWNER, 0, expected.len() - 1, |_, _| true),
        Err(FixedModelError::ResourceLimit(
            "prepared control notification exceeds peer PDU"
        ))
    ));
    let retried = model
        .poll_report(OWNER, 0, expected.len(), |_, _| true)
        .unwrap()
        .unwrap();
    assert_eq!(retried, expected);
    model.report_queued(OWNER);
    assert!(
        model
            .poll_report(OWNER, 0, expected.len(), |_, _| true)
            .unwrap()
            .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn acknowledging_one_control_rotates_even_if_it_refills() {
    let (mut model, _) = model(ControlModel::DirectEnhanced);
    add_other_control(&mut model, Arc::new(AtomicUsize::new(0)));
    for item in [b"LLN0$CO$Pos$Oper".as_slice(), b"LLN0$CO$Other$Oper"] {
        assert_eq!(
            model
                .write_control(&spec(item), &command(1, false), OWNER)
                .unwrap()
                .unwrap(),
            WriteResult::Success,
        );
    }
    for reference in ["LD/LLN0$CO$Pos", "LD/LLN0$CO$Other"] {
        model
            .complete_control(reference, OWNER, 1, CommandTermination::Success)
            .unwrap();
    }
    let first = model.control_output(OWNER, &mut |_, _| true).unwrap();
    assert_eq!(
        model.control_output(OWNER, &mut |_, _| true).unwrap(),
        first
    );
    assert!(model.control_output_queued(OWNER));
    operate(&mut model, 2, false);
    model
        .complete_control("LD/LLN0$CO$Pos", OWNER, 2, CommandTermination::Success)
        .unwrap();
    let second = model.control_output(OWNER, &mut |_, _| true).unwrap();
    let report = openiec61850_mms::variable_access::information_report::decode_information_report(
        &second,
        InformationReportLimits::default(),
    )
    .unwrap();
    assert_eq!(
        report.variables,
        VariableAccess::ListOfVariables(vec![spec(b"LLN0$CO$Other$Oper").name]),
    );
    assert!(model.control_output_queued(OWNER));
    assert!(model.controls[0].output.is_some());
    assert!(model.controls[1].output.is_none());
}

#[test]
fn queued_notification_does_not_bypass_due_commands_authorization_check() {
    let (mut model, _) = model(ControlModel::DirectEnhanced);
    let calls = Arc::new(AtomicUsize::new(0));
    add_other_control(&mut model, calls.clone());
    operate(&mut model, 1, false);
    model
        .complete_control("LD/LLN0$CO$Pos", OWNER, 1, CommandTermination::Success)
        .unwrap();
    assert_eq!(
        model
            .write_control(&spec(b"LLN0$CO$Other$Oper"), &command(2, true), OWNER)
            .unwrap()
            .unwrap(),
        WriteResult::Success
    );
    model.set_time(1000);
    assert!(
        model
            .control_output(OWNER, &mut |_, name| name != "LD/LLN0$CO$Other")
            .is_some()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        model.controls[1].core.state(),
        crate::control::ControlState::Idle
    );
    model.control_output_queued(OWNER);
    assert!(model.control_output(OWNER, &mut |_, _| true).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

struct RemovalHandler {
    calls: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
impl ControlHandler for RemovalHandler {
    type Error = u16;
    fn operate(&mut self, _: ControlOperation<'_>) -> Result<(), Self::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
impl Drop for RemovalHandler {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}
#[test]
fn idle_control_removal_drops_handler_once_and_remaps_surviving_status_policy() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, calls) = model(mode);
        let drops = Arc::new(AtomicUsize::new(0));
        model.controls[0].handler = Box::new(RemovalHandler {
            calls: calls.clone(),
            drops: drops.clone(),
        });
        model
            .add_variable(
                FixedVariable {
                    domain: b"LD".to_vec(),
                    item: b"LLN0$ST$Status$stVal".to_vec(),
                    encoded_value: vec![0x83, 1, 0],
                },
                TypeDescription::Boolean,
            )
            .unwrap();
        let status = spec(b"LLN0$ST$Status$stVal");
        model.set_remote_writable(status.name, false).unwrap();
        model.remove_controls(&[spec(b"LLN0$CO$Pos").name]).unwrap();
        assert!(model.controls.is_empty());
        assert_eq!(model.variables.len(), 1);
        assert_eq!(model.position(status.name), Some(0));
        assert!(!model.remote_writable[0]);
        assert_eq!(
            model.read_local(&status),
            AccessResult::Success(Data::Boolean(false))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        drop(model);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn control_removal_preflight_preserves_handler_on_invalid_batch_and_pending_output() {
    let (mut model, calls) = model(ControlModel::Direct);
    let drops = Arc::new(AtomicUsize::new(0));
    model.controls[0].handler = Box::new(RemovalHandler {
        calls: calls.clone(),
        drops: drops.clone(),
    });
    let base = spec(b"LLN0$CO$Pos").name;
    let missing = spec(b"LLN0$CO$Missing").name;
    let before = model.variables.clone();
    for targets in [vec![base, missing], vec![base, base]] {
        assert!(model.remove_controls(&targets).is_err());
        assert_eq!(model.variables, before);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
    }
    model.controls[0].rejection = Some((OWNER, "LD/LLN0$CO$Pos$Oper".into(), vec![1]));
    assert!(model.remove_controls(&[base]).is_err());
    assert_eq!(model.variables, before);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    model.controls[0].rejection = None;
    model
        .data_sets
        .define_dynamic(
            AssociationId(91),
            "$AA/meta".into(),
            vec!["LD/LLN0$CF$Pos$ctlModel".into()],
        )
        .unwrap();
    assert!(model.remove_controls(&[base]).is_err());
    assert_eq!(model.variables, before);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    model
        .remove_data_sets(&[(
            crate::data_set::DataSetScope::AssociationSpecific(AssociationId(91)),
            "$AA/meta",
        )])
        .unwrap();
    model.remove_controls(&[base]).unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}
#[test]
fn selected_scheduled_detached_and_enhanced_commands_block_removal() {
    let base = spec(b"LLN0$CO$Pos").name;
    let (mut selected, calls) = model(ControlModel::SelectBeforeOperate);
    selected.controls[0]
        .core
        .select(OWNER, selected.now)
        .unwrap();
    assert!(selected.remove_controls(&[base]).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let (mut scheduled, calls) = model_policy(ControlModel::DirectEnhanced, false);
    operate(&mut scheduled, 1, true);
    assert!(scheduled.remove_controls(&[base]).is_err());
    scheduled.disconnect(OWNER);
    assert!(scheduled.controls[0].detached);
    assert!(scheduled.remove_controls(&[base]).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let (mut enhanced, calls) = model(ControlModel::DirectEnhanced);
    operate(&mut enhanced, 1, false);
    assert!(enhanced.remove_controls(&[base]).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
