//! Shared lifecycle preserves exact original ownership and association number admission.
use core::convert::Infallible;
use openiec61850_mms::caller_ied::control::*;
#[test]
fn four_models_claim_once_and_never_substitute_termination_for_ack() {
    for model in [
        ControlModel::DirectNormal,
        ControlModel::SboNormal,
        ControlModel::DirectEnhanced,
        ControlModel::SboEnhanced,
    ] {
        let mut numbers = CallerControlNumbers::new(255).unwrap();
        let mut lifecycle = CallerControlLifecycle::new(model, false, &numbers).unwrap();
        let sbo = matches!(model, ControlModel::SboNormal | ControlModel::SboEnhanced);
        if sbo {
            lifecycle
                .admitted::<Infallible>(CallerControlStep::Select, 7, &mut numbers)
                .unwrap();
            assert!(lifecycle.accept_success::<Infallible>(8).is_err());
            assert_eq!(lifecycle.recovery().pending, Some(7));
            lifecycle.accept_success::<Infallible>(7).unwrap();
        }
        lifecycle
            .admitted::<Infallible>(CallerControlStep::Operate, 9, &mut numbers)
            .unwrap();
        assert_eq!(numbers.next(), None);
        assert_eq!(lifecycle.recovery().command_number, Some(255));
        assert!(CallerControlLifecycle::new(model, false, &numbers).is_err());
        if matches!(
            model,
            ControlModel::DirectEnhanced | ControlModel::SboEnhanced
        ) {
            lifecycle
                .termination::<Infallible>(CommandTermination::Success)
                .unwrap();
            assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Operating);
            assert_eq!(lifecycle.recovery().pending, Some(9));
        }
        lifecycle.accept_success::<Infallible>(9).unwrap();
        assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Complete);
        assert!(!lifecycle.recovery().outcome_possible);
        lifecycle.fail();
        assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Complete);
    }
}
#[test]
fn enhanced_failure_requires_matching_operate_ack_in_either_order() {
    let failure = CommandTermination::Failure {
        error: 1,
        additional_cause: 10,
    };
    for (model, early) in [ControlModel::DirectEnhanced, ControlModel::SboEnhanced]
        .into_iter()
        .flat_map(|model| [false, true].map(|early| (model, early)))
    {
        let mut numbers = CallerControlNumbers::new(4).unwrap();
        let mut lifecycle = CallerControlLifecycle::new(model, true, &numbers).unwrap();
        if model == ControlModel::SboEnhanced {
            lifecycle
                .admitted::<Infallible>(CallerControlStep::Select, 7, &mut numbers)
                .unwrap();
            lifecycle.accept_success::<Infallible>(7).unwrap();
        }
        lifecycle
            .admitted::<Infallible>(CallerControlStep::Operate, 8, &mut numbers)
            .unwrap();
        if early {
            lifecycle.termination::<Infallible>(failure).unwrap();
            assert!(lifecycle.accept_success::<Infallible>(9).is_err());
            assert_eq!(lifecycle.recovery().pending, Some(8));
            assert!(lifecycle.recovery().outcome_possible);
        }
        lifecycle.accept_success::<Infallible>(8).unwrap();
        if !early {
            assert_eq!(
                lifecycle.recovery().phase,
                CallerControlPhase::AwaitTermination
            );
            assert!(
                lifecycle
                    .acknowledge_scheduled_outcome::<Infallible>()
                    .is_err()
            );
            lifecycle.termination::<Infallible>(failure).unwrap();
        }
        assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Complete);
        assert_eq!(lifecycle.recovery().termination, Some(failure));
        assert!(!lifecycle.recovery().outcome_possible);
        assert!(
            lifecycle
                .termination::<Infallible>(CommandTermination::Success)
                .is_err()
        );
        assert_eq!(lifecycle.recovery().termination, Some(failure));
        assert_eq!(numbers.next(), Some(5));
    }
}

#[test]
fn stale_candidate_denial_conflict_and_retirement_keep_uncertainty() {
    let mut numbers = CallerControlNumbers::new(0).unwrap();
    let mut original =
        CallerControlLifecycle::new(ControlModel::SboEnhanced, false, &numbers).unwrap();
    let mut stale = original;
    original
        .admitted::<Infallible>(CallerControlStep::Select, 0, &mut numbers)
        .unwrap();
    assert!(
        stale
            .admitted::<Infallible>(CallerControlStep::Select, 1, &mut numbers)
            .is_err()
    );
    assert_eq!(stale.recovery().phase, CallerControlPhase::Idle);
    assert_eq!(numbers.next(), Some(1));
    original.accept_success::<Infallible>(0).unwrap();
    original
        .admitted::<Infallible>(CallerControlStep::Operate, 2, &mut numbers)
        .unwrap();
    original
        .termination::<Infallible>(CommandTermination::Success)
        .unwrap();
    assert!(
        original
            .termination::<Infallible>(CommandTermination::Failure {
                error: -3,
                additional_cause: 99
            })
            .is_err()
    );
    let history = original.recovery();
    assert_eq!(
        (history.phase, history.pending),
        (CallerControlPhase::Failed, Some(2))
    );
    assert!(history.selection_possible && history.outcome_possible);
    original.retired(99);
    assert_eq!(original.recovery().pending, Some(2));
    original.retired(2);
    assert_eq!(original.recovery().pending, None);
    assert!(original.recovery().outcome_possible);
    let mut denied =
        CallerControlLifecycle::new(ControlModel::DirectNormal, false, &numbers).unwrap();
    denied
        .admitted::<Infallible>(CallerControlStep::Operate, 3, &mut numbers)
        .unwrap();
    assert!(denied.negative::<Infallible>(4).is_err());
    denied.negative::<Infallible>(3).unwrap();
    assert!(denied.recovery().outcome_possible);
    assert_eq!(numbers.next(), Some(2));
}
#[test]
fn interrupted_scheduled_cancel_retains_uncertainty_and_never_reuses_ctl_num() {
    for model in [
        ControlModel::DirectNormal,
        ControlModel::SboNormal,
        ControlModel::DirectEnhanced,
        ControlModel::SboEnhanced,
    ] {
        let mut numbers = CallerControlNumbers::new(254).unwrap();
        let mut operation = CallerControlLifecycle::new(model, true, &numbers).unwrap();
        if matches!(model, ControlModel::SboNormal | ControlModel::SboEnhanced) {
            operation
                .admitted::<Infallible>(CallerControlStep::Select, 6, &mut numbers)
                .unwrap();
            operation.accept_success::<Infallible>(6).unwrap();
        }
        operation
            .admitted::<Infallible>(CallerControlStep::Operate, 7, &mut numbers)
            .unwrap();
        operation.accept_success::<Infallible>(7).unwrap();
        operation
            .admitted::<Infallible>(CallerControlStep::Cancel, 8, &mut numbers)
            .unwrap();
        let mut refused = operation;
        assert!(refused.negative::<Infallible>(7).is_err());
        assert_eq!(refused.recovery().pending, Some(8));
        refused.negative::<Infallible>(8).unwrap();
        assert_eq!(refused.recovery().pending, None);
        assert!(refused.recovery().outcome_possible);

        operation.fail();
        operation.retired(7);
        assert_eq!(operation.recovery().pending, Some(8));
        assert!(operation.accept_success::<Infallible>(8).is_err());
        operation.retired(8);
        let recovery = operation.recovery();
        assert_eq!(recovery.phase, CallerControlPhase::Failed);
        assert_eq!(recovery.pending, None);
        assert_eq!(recovery.command_number, Some(254));
        assert!(recovery.outcome_possible);
        assert!(
            operation
                .preflight::<Infallible>(CallerControlStep::Cancel, &numbers)
                .is_err()
        );
        assert_eq!(numbers.next(), Some(255));
    }
}

#[test]
fn scheduled_outcome_and_explicit_cancel_are_separate_acknowledgements() {
    for (model, cancel) in [ControlModel::DirectNormal, ControlModel::SboNormal]
        .into_iter()
        .flat_map(|model| [false, true].map(|cancel| (model, cancel)))
    {
        let mut numbers = CallerControlNumbers::new(4).unwrap();
        let mut lifecycle = CallerControlLifecycle::new(model, true, &numbers).unwrap();
        if model == ControlModel::SboNormal {
            lifecycle
                .admitted::<Infallible>(CallerControlStep::Select, 0, &mut numbers)
                .unwrap();
            lifecycle.accept_success::<Infallible>(0).unwrap();
        }
        lifecycle
            .admitted::<Infallible>(CallerControlStep::Operate, 1, &mut numbers)
            .unwrap();
        assert!(
            lifecycle
                .acknowledge_scheduled_outcome::<Infallible>()
                .is_err()
        );
        lifecycle.accept_success::<Infallible>(1).unwrap();
        assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Scheduled);
        assert!(lifecycle.recovery().outcome_possible);
        if cancel {
            lifecycle
                .admitted::<Infallible>(CallerControlStep::Cancel, 2, &mut numbers)
                .unwrap();
            lifecycle.accept_success::<Infallible>(2).unwrap();
            assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Cancelled);
        } else {
            lifecycle
                .acknowledge_scheduled_outcome::<Infallible>()
                .unwrap();
            assert_eq!(lifecycle.recovery().phase, CallerControlPhase::Complete);
        }
        assert!(!lifecycle.recovery().outcome_possible);
        assert!(
            lifecycle
                .acknowledge_scheduled_outcome::<Infallible>()
                .is_err()
        );
        assert_eq!(numbers.next(), Some(5));
    }
}
