//! Trusted process candidates share the original selection engine and preserve peer permissions.
use super::*;
#[test]
fn process_candidates_can_abort_or_commit_disjoint_read_only_parent_updates() {
    fixture(|model| {
        let first = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let second = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let vars = [member(NAMES[2], &first), member(NAMES[2], &second)];
        let proposed = [BorrowedData::Integer(10), BorrowedData::Integer(20)];
        let limits = CallerMmsWriteLimits {
            allow_repeated_parent: true,
            ..Default::default()
        };
        let mut bytes = [[0x55; 64]; 2];
        let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        for commit in [false, true] {
            {
                let prepared = model
                    .prepare_process_update(
                        BorrowedVariables::from_slice(&vars),
                        BorrowedDataValues::from_slice(&proposed),
                        limits,
                        &mut scratch,
                    )
                    .unwrap();
                assert_eq!(prepared.len(), 2);
                assert_eq!(prepared.candidate_encoded(0), prepared.candidate_encoded(1));
                let mut original = [0; 16];
                let mut candidate = [0; 16];
                let a = prepared
                    .encode_original_projection_into(
                        0,
                        vars[0].alternate_access,
                        CallerMmsReadLimits::default(),
                        &mut original,
                    )
                    .unwrap();
                let b = prepared
                    .encode_candidate_projection_into(
                        0,
                        vars[0].alternate_access,
                        CallerMmsReadLimits::default(),
                        &mut candidate,
                    )
                    .unwrap();
                assert_eq!(&original[..a], &[0x85, 1, 1]);
                assert_eq!(&candidate[..b], &[0x85, 1, 10]);
                if commit {
                    prepared.commit();
                }
            }
            assert_eq!(
                sample(model, NAMES[2], 0),
                if commit {
                    proposed[0]
                } else {
                    BorrowedData::Integer(1)
                }
            );
            assert_eq!(
                sample(model, NAMES[2], 1),
                if commit {
                    proposed[1]
                } else {
                    BorrowedData::Integer(2)
                }
            );
        }
        assert_eq!(model.writable(NAMES[2]), Some(false));
        assert_eq!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&vars),
                BorrowedDataValues::from_slice(&proposed),
                limits,
                &mut scratch
            ),
            Err(CallerMmsModelError::ReadOnly(0))
        );
        assert!(matches!(
            model.prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&vars),
                BorrowedDataValues::from_slice(&proposed),
                limits,
                &mut scratch,
                &mut CallerMmsDenyAll
            ),
            Err(CallerMmsModelError::ReadOnly(0))
        ));
    });
}
#[test]
fn process_staging_keeps_all_non_permission_validation_and_atomic_failure_guards() {
    fixture(|model| {
        let path = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let bad = [
            AlternateAccessStep::Index(99),
            AlternateAccessStep::Component(b"sample"),
        ];
        for case in 0..9 {
            let mut vars = [member(NAMES[2], &path), member(NAMES[1], &path)];
            let mut proposed = [BorrowedData::Integer(10), BorrowedData::Integer(20)];
            let mut limits = CallerMmsWriteLimits::default();
            match case {
                0 => proposed[1] = BorrowedData::Boolean(true),
                1 => vars[1].name = ObjectName::VmdSpecific(b"missing"),
                2 => vars[1].alternate_access = member(NAMES[1], &bad).alternate_access,
                3 => vars[1] = vars[0],
                4 => {
                    vars[1] = vars[0];
                    limits.allow_repeated_parent = true;
                }
                5 => limits.max_candidate_bytes = 1,
                6 => limits.max_projection_work = 0,
                _ => {}
            }
            let mut bytes = [[0x55; 64]; 2];
            let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let count = if case == 7 { 1 } else { 2 };
            let values = if case == 8 {
                &proposed[..1]
            } else {
                &proposed[..]
            };
            assert!(
                model
                    .prepare_process_update(
                        BorrowedVariables::from_slice(&vars),
                        BorrowedDataValues::from_slice(values),
                        limits,
                        &mut scratch[..count]
                    )
                    .is_err()
            );
            for name in NAMES {
                assert_eq!(sample(model, name, 0), BorrowedData::Integer(1));
                assert_eq!(sample(model, name, 1), BorrowedData::Integer(2));
            }
            assert_eq!(model.writable(NAMES[2]), Some(false));
        }
    });
}
