//! Shared original-owner SGCB admission, readback and conservative mutation history.
use core::convert::Infallible;
use openiec61850_mms::{caller_ied::settings::*, variable_access::WriteResult};
type E = CallerSettingGroupSessionError<Infallible>;
fn status(edit_group: u32) -> SettingGroupStatus {
    SettingGroupStatus {
        number_of_groups: 3,
        active_group: 1,
        edit_group,
        confirm_edit: false,
        last_activation: [0; 8],
        reservation_seconds: Some(10),
    }
}
fn admit(s: &mut CallerSettingGroupLifecycle, step: CallerSettingGroupStep, id: u32) {
    let before = s.recovery();
    s.preflight::<Infallible>(step).unwrap();
    s.preflight::<Infallible>(step).unwrap();
    assert_eq!(s.recovery(), before); // Nonmutating queue preflight/refusal.
    s.admitted::<Infallible>(step, id).unwrap();
    let pending = s.recovery();
    assert_eq!(s.admitted::<Infallible>(step, id + 100), Err(E::State));
    assert_eq!(s.recovery(), pending);
}
fn editing() -> CallerSettingGroupLifecycle {
    use CallerSettingGroupStep as S;
    let mut s = CallerSettingGroupLifecycle::new(2, 1).unwrap();
    admit(&mut s, S::Status, 0);
    let before = s.recovery();
    assert_eq!(
        s.accept_status::<Infallible>(99, status(0)),
        Err(E::Response)
    );
    assert_eq!(s.recovery(), before);
    s.accept_status::<Infallible>(0, status(0)).unwrap();
    assert!(!s.recovery().selection_possible);
    admit(&mut s, S::Select, 1);
    assert!(s.recovery().selection_possible);
    s.accept_write::<Infallible>(1, WriteResult::Success)
        .unwrap();
    admit(&mut s, S::Status, 2);
    s.accept_status::<Infallible>(2, status(2)).unwrap();
    assert_eq!(s.recovery().phase, CallerSettingGroupPhase::Editing);
    s
}
#[test]
fn read_write_metadata_confirm_and_both_release_profiles_share_one_lifecycle() {
    use CallerSettingGroupPhase as P;
    use CallerSettingGroupStep as S;
    for retains_selection in [false, true] {
        let mut s = editing();
        for (step, id) in [(S::Read, 3), (S::Describe, 4)] {
            admit(&mut s, step, id);
            s.accept_value::<Infallible>(id).unwrap();
            assert_eq!(
                (s.recovery().phase, s.recovery().writes_admitted),
                (P::Editing, 0)
            );
        }
        admit(&mut s, S::Stage, 5);
        assert_eq!(s.recovery().writes_admitted, 1);
        assert!(s.recovery().staged_possible);
        s.accept_write::<Infallible>(5, WriteResult::Success)
            .unwrap();
        let before = s.recovery();
        assert_eq!(s.preflight::<Infallible>(S::Stage), Err(E::WriteLimit));
        assert_eq!(s.admitted::<Infallible>(S::Stage, 50), Err(E::WriteLimit));
        assert_eq!(s.recovery(), before);
        admit(&mut s, S::Confirm, 6);
        assert!(s.recovery().confirmation_possible);
        s.accept_write::<Infallible>(6, WriteResult::Success)
            .unwrap();
        assert!(s.recovery().confirmed);
        assert!(!s.recovery().confirmation_possible);
        assert!(!s.recovery().staged_possible);
        assert!(s.recovery().selection_possible);
        admit(&mut s, S::Status, 7);
        s.accept_status::<Infallible>(7, status(if retains_selection { 2 } else { 0 }))
            .unwrap();
        if retains_selection {
            assert_eq!(s.recovery().phase, P::Confirmed);
            assert_eq!(s.preflight::<Infallible>(S::Stage), Err(E::State));
            admit(&mut s, S::Release, 8);
            s.accept_write::<Infallible>(8, WriteResult::Success)
                .unwrap();
            assert!(s.recovery().selection_possible); // Release ACK is not selection readback.
            admit(&mut s, S::Status, 9);
            s.accept_status::<Infallible>(9, status(0)).unwrap();
        }
        assert_eq!(s.recovery().phase, P::Complete);
        assert!(!s.recovery().selection_possible);
        let complete = s.recovery();
        s.fail();
        s.retired(99);
        assert_eq!(s.recovery(), complete);
        assert_eq!(s.preflight::<Infallible>(S::Confirm), Err(E::State));
    }
}
#[test]
fn negatives_denial_and_owner_cancellation_preserve_uncertain_effects() {
    use CallerSettingGroupStep as S;
    for failure in 0..3 {
        let mut s = editing();
        admit(&mut s, S::Stage, 3);
        if failure == 0 {
            assert_eq!(
                s.accept_write::<Infallible>(3, WriteResult::Failure(7)),
                Err(E::Denied(7))
            );
        } else {
            s.accept_write::<Infallible>(3, WriteResult::Success)
                .unwrap();
            admit(&mut s, S::Confirm, 4);
            if failure == 1 {
                let before = s.recovery();
                assert_eq!(s.negative::<Infallible>(99), Err(E::Response));
                assert_eq!(s.recovery(), before);
                s.negative::<Infallible>(4).unwrap();
            } else {
                s.fail();
                s.retired(99);
                assert_eq!(s.recovery().pending, Some(4));
                s.retired(4);
            }
            assert!(s.recovery().confirmation_possible);
            assert!(!s.recovery().confirmed);
        }
        assert_eq!(s.recovery().phase, CallerSettingGroupPhase::Failed);
        assert_eq!(s.recovery().pending, None);
        assert_eq!(s.recovery().writes_admitted, 1);
        assert!(s.recovery().selection_possible);
        assert!(s.recovery().staged_possible);
        assert_eq!(s.preflight::<Infallible>(S::Release), Err(E::State)); // Uncertain mutation cannot be silently released.
    }
}
#[test]
fn range_selection_and_discarded_edit_profiles_keep_definitive_readback() {
    use CallerSettingGroupStep as S;
    assert!(matches!(
        CallerSettingGroupLifecycle::new(0, 1),
        Err(E::Profile(SettingGroupError::Range))
    ));
    assert!(matches!(
        CallerSettingGroupLifecycle::new(1, 0),
        Err(E::State)
    ));
    let mut busy = CallerSettingGroupLifecycle::new(2, 1).unwrap();
    admit(&mut busy, S::Status, 0);
    assert_eq!(
        busy.accept_status::<Infallible>(0, status(1)),
        Err(E::Selection)
    );
    assert_eq!(busy.recovery().status, Some(status(1)));
    assert!(!busy.recovery().selection_possible);
    let mut s = editing();
    admit(&mut s, S::Stage, 3);
    s.accept_write::<Infallible>(3, WriteResult::Success)
        .unwrap();
    admit(&mut s, S::Release, 4);
    s.accept_write::<Infallible>(4, WriteResult::Success)
        .unwrap();
    admit(&mut s, S::Status, 5);
    s.accept_status::<Infallible>(5, status(0)).unwrap();
    assert!(!s.recovery().confirmed);
    assert!(!s.recovery().staged_possible);
    let mut changed = editing();
    admit(&mut changed, S::Release, 4);
    changed
        .accept_write::<Infallible>(4, WriteResult::Success)
        .unwrap();
    admit(&mut changed, S::Status, 5);
    let mut readback = status(0);
    readback.number_of_groups = 2;
    assert_eq!(
        changed.accept_status::<Infallible>(5, readback),
        Err(E::Profile(SettingGroupError::Range))
    );
    assert_eq!(changed.recovery().status, Some(readback));
    assert!(changed.recovery().selection_possible);
    assert_eq!(changed.recovery().phase, CallerSettingGroupPhase::Failed);
}
