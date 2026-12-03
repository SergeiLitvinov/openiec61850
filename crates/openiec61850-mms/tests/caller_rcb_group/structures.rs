//! Whole original URCB disclosure, complete admission and per-field policy boundaries.
use super::*;
const PARENT: ObjectName<'static> = name(b"LLN0$RP$r1");
#[test]
fn whole_urcb_is_live_in_single_and_group_services_without_reserving() {
    fixture(|group, metrics| {
        metrics[0].parent.set(true);
        let names = [PARENT, B_SEQUENCE];
        let mut out = [0; 1024];
        let length = group.handle_service(read(1, &names), &mut out).unwrap();
        let results = decode_read_response_borrowed(&out[..length]).unwrap().1;
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            results.iter().next()
        else {
            panic!()
        };
        assert_eq!(fields.len(), 11);
        assert_eq!(
            fields.iter().next(),
            Some(BorrowedData::VisibleString(b"rpt"))
        );
        assert_eq!(fields.iter().nth(1), Some(BorrowedData::Boolean(false)));
        assert_eq!(fields.iter().nth(2), Some(BorrowedData::Boolean(false)));
        assert_eq!(
            fields.iter().nth(3),
            Some(BorrowedData::VisibleString(b"LD/LLN0$values"))
        );
        assert_eq!(fields.iter().nth(4), Some(BorrowedData::Unsigned(7)));
        assert_eq!(metrics[0].parent_calls.get(), 1);
        assert_eq!(metrics[0].leaf_calls.get(), 11);
        assert!(group.endpoints[0].runtime().owner().is_none());
        let length = group.endpoints[0]
            .handle_service(read(2, &[PARENT]), &mut out)
            .unwrap();
        assert!(matches!(
            decode_read_response_borrowed(&out[..length])
                .unwrap()
                .1
                .iter()
                .next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Structure(_)))
        ));
        assert_eq!(metrics[0].parent_calls.get(), 2);
        assert_eq!(metrics[0].leaf_calls.get(), 22);
    });
}
#[test]
fn whole_reply_capacity_and_parent_and_late_leaf_authority_are_independent() {
    fixture(|group, metrics| {
        let request = read(1, &[PARENT]);
        let mut short = [0xa5; 8];
        assert!(group.handle_service(request, &mut short).is_err());
        assert_eq!(short, [0xa5; 8]);
        assert_eq!(metrics[0].batches.get(), 0);
        assert_eq!(metrics[0].parent_calls.get(), 0);
        let mut out = [0xa5; 1024];
        assert!(matches!(
            group.handle_service(request, &mut out),
            Err(CallerMmsRcbServiceError::Denied(Some(0)))
        ));
        assert_eq!(out, [0xa5; 1024]);
        assert_eq!(metrics[0].parent_calls.get(), 1);
        assert_eq!(metrics[0].leaf_calls.get(), 0);
        metrics[0].parent.set(true);
        metrics[0]
            .deny_attribute
            .set(Some(CallerRcbAttribute::Unbuffered(
                UrcbAttribute::TriggerOptions,
            )));
        assert!(matches!(
            group.handle_service(request, &mut out),
            Err(CallerMmsRcbServiceError::Denied(Some(0)))
        ));
        assert_eq!(out, [0xa5; 1024]);
        assert_eq!(metrics[0].leaf_calls.get(), 9);
        assert!(group.endpoints[0].runtime().owner().is_none());
    });
}
#[test]
fn parent_write_and_unimplemented_buffered_parent_do_not_fabricate_state() {
    fixture(|group, metrics| {
        let mut out = [0xa5; 1024];
        assert!(
            group
                .handle_service(
                    write(1, &[PARENT], &[BorrowedData::Boolean(true)]),
                    &mut out
                )
                .is_err()
        );
        assert!(
            group
                .handle_service(read(2, &[name(b"LLN0$BR$r2")]), &mut out)
                .is_err()
        );
        assert_eq!(out, [0xa5; 1024]);
        assert_eq!(metrics[0].batches.get(), 0);
        assert_eq!(metrics[1].batches.get(), 0);
        assert!(group.endpoints[0].runtime().owner().is_none());
        assert!(group.endpoints[1].runtime().owner().is_none());
    });
}
