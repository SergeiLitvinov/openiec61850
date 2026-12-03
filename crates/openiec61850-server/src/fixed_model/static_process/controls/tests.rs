use super::*;
use crate::{
    control::{ControlModel, ControlOperation},
    fixed_model::controls::tests::{command, model},
};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    data::Data,
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableSpecification, WriteResult,
        encode_read_request,
    },
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
fn seed(mode: ControlModel) -> StaticControl<'static> {
    StaticControl {
        domain: b"LD",
        item: b"LLN0$CO$Pos",
        policy: ControlPolicy {
            model: mode,
            ..ControlPolicy::default()
        },
    }
}
fn handlers(count: usize, calls: &Arc<AtomicUsize>) -> Vec<StaticControlHandler> {
    (0..count)
        .map(|_| {
            let calls = calls.clone();
            Box::new(move |_: ControlOperation<'_>| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<(), u16>(())
            }) as StaticControlHandler
        })
        .collect()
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
#[test]
fn installs_all_models_idle_without_actuation_and_uses_explicit_handlers() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, old_calls) = model(mode);
        model.controls.clear();
        let calls = Arc::new(AtomicUsize::new(0));
        model
            .apply_static_controls(&[seed(mode)], handlers(1, &calls), 4096)
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        if mode == ControlModel::SelectBeforeOperate {
            let mut request = Vec::new();
            encode_read_request(
                1,
                &ReadRequest {
                    variables: VariableAccess::ListOfVariables(vec![spec(b"LLN0$CO$Pos$SBO").name]),
                    specification_with_result: false,
                },
                &mut request,
            )
            .unwrap();
            model.dispatch(&request).unwrap();
        } else if mode == ControlModel::SelectBeforeOperateEnhanced {
            assert_eq!(
                model.write_control(
                    &spec(b"LLN0$CO$Pos$SBOw"),
                    &command(1, false),
                    crate::report_control::AssociationId(0)
                ),
                Some(Ok(WriteResult::Success))
            );
        }
        assert!(
            model
                .apply_static_controls(&[seed(mode)], handlers(1, &calls), 4096)
                .is_err()
        );
        assert_eq!(
            model.write_control(
                &spec(b"LLN0$CO$Pos$Oper"),
                &command(1, false),
                crate::report_control::AssociationId(0)
            ),
            Some(Ok(WriteResult::Success))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(old_calls.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn failed_batch_preserves_process_values_and_existing_control_handler() {
    let (mut fresh, calls) = model(ControlModel::Direct);
    fresh.controls.clear();
    let before: Vec<_> = fresh
        .variables
        .iter()
        .map(|v| v.encoded_value.clone())
        .collect();
    let good = seed(ControlModel::Direct);
    for bad in [
        good,
        StaticControl {
            item: b"LLN0$CO$Missing",
            ..good
        },
        seed(ControlModel::DirectEnhanced),
    ] {
        assert!(
            fresh
                .apply_static_controls(&[good, bad], handlers(2, &calls), 4096)
                .is_err()
        );
        assert!(fresh.controls.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            before,
            fresh
                .variables
                .iter()
                .map(|v| v.encoded_value.clone())
                .collect::<Vec<_>>()
        );
    }
    fresh
        .apply_static_controls(&[good], handlers(1, &calls), 4096)
        .unwrap();
    assert!(
        fresh
            .apply_static_controls(&[good], handlers(1, &calls), 4096)
            .is_err()
    );
    assert_eq!(
        fresh.write_control(
            &spec(b"LLN0$CO$Pos$Oper"),
            &command(1, false),
            crate::report_control::AssociationId(0)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn rejects_policy_quotas_handler_count_and_missing_typed_fields() {
    let (mut model, calls) = model(ControlModel::SelectBeforeOperate);
    model.controls.clear();
    let good = seed(ControlModel::SelectBeforeOperate);
    for policy in [
        ControlPolicy {
            selection_timeout: 0,
            ..good.policy
        },
        ControlPolicy {
            max_value_size: 0,
            ..good.policy
        },
        ControlPolicy {
            max_value_size: 1024 * 1024 + 1,
            ..good.policy
        },
        ControlPolicy {
            max_origin_size: 65,
            ..good.policy
        },
    ] {
        assert!(
            model
                .apply_static_controls(
                    &[StaticControl { policy, ..good }],
                    handlers(1, &calls),
                    4096
                )
                .is_err()
        );
    }
    assert!(model.apply_static_controls(&[good], vec![], 4096).is_err());
    assert!(
        model
            .apply_static_controls(&[good], handlers(1, &calls), 1)
            .is_err()
    );
    assert!(
        model
            .apply_static_controls(&[good; 129], handlers(129, &calls), 16384)
            .is_err()
    );
    let position = model.position(spec(b"LLN0$CO$Pos$Oper").name).unwrap();
    model.variable_types[position] = None;
    assert!(
        model
            .apply_static_controls(&[good], handlers(1, &calls), 4096)
            .is_err()
    );
    assert!(model.controls.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    model.apply_static_controls(&[], vec![], 1).unwrap();
    // Keep validation failures independent of value decoding.
    assert_eq!(
        model.read_local(&spec(b"LLN0$CF$Pos$ctlModel")),
        openiec61850_mms::variable_access::AccessResult::Success(Data::Integer(2))
    );
}
