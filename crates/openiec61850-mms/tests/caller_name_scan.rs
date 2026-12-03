//! Original bounded caller-memory name traversal tests, using no owned codecs.
use openiec61850_mms::services::*;
fn limits(names: usize, bytes: usize) -> CallerNameListScanLimits {
    CallerNameListScanLimits {
        max_identifiers: names,
        max_name_bytes: bytes,
        ..Default::default()
    }
}
fn response(id: u32, names: &[&[u8]], more: bool, bytes: &mut [u8]) -> usize {
    encode_get_name_list_response_into(id, names, more, bytes).unwrap()
}
#[test]
fn restart_forgets_prior_marker_names_and_usage_but_keeps_scope_and_quotas() {
    let mut slots = [CallerNameListSlot::EMPTY; 2];
    let mut bytes = [0x55; 8];
    let mut scan = CallerNameListScan::new(
        ObjectClass::NamedVariable,
        ObjectScope::DomainSpecific(b"LD0"),
        limits(2, 8),
        50,
        &mut slots,
        &mut bytes,
    )
    .unwrap();
    let mut wire = [0; 64];
    assert!(scan.restart(1, 60).is_err());
    let length = response(1, &[b"old"], true, &mut wire);
    scan.accept_response(1, 1, &wire[..length]).unwrap();
    scan.cancel();
    scan.restart(1, 60).unwrap();
    assert_eq!(scan.deadline_ms(), 60);
    assert_eq!(scan.usage(), CallerNameListScanUsage::default());
    assert_eq!(scan.request(1).unwrap().continue_after, None);
    let length = response(2, &[b"old"], false, &mut wire);
    scan.accept_response(2, 1, &wire[..length]).unwrap();
    assert_eq!(scan.identifier(0).unwrap(), b"old");
    let before = scan.usage();
    assert!(scan.restart(60, 60).is_err());
    assert_eq!(scan.identifier(0).unwrap(), b"old");
    assert_eq!(scan.usage(), before);
    assert_eq!(scan.deadline_ms(), 60);
    scan.restart(1, 70).unwrap();
    assert!(scan.identifier(0).is_err());
    assert_eq!(scan.object_scope(), ObjectScope::DomainSpecific(b"LD0"));
    assert_eq!(scan.limits(), limits(2, 8));
    let length = response(3, &[b"a", b"b", b"c"], false, &mut wire);
    assert!(scan.accept_response(3, 1, &wire[..length]).is_err());
    assert_eq!(scan.usage(), CallerNameListScanUsage::default());
    let length = response(3, &[], false, &mut wire);
    scan.accept_response(3, 1, &wire[..length]).unwrap();
    assert_eq!(scan.state(), CallerNameListScanState::Complete);
    assert!(scan.identifier(0).is_err());
}
#[test]
fn scopes_exact_marker_copy_order_and_completed_storage_survive_receive_overwrite() {
    for scope in [
        ObjectScope::VmdSpecific,
        ObjectScope::DomainSpecific(b"LD0"),
        ObjectScope::AssociationSpecific,
    ] {
        let mut slots = [CallerNameListSlot::EMPTY; 4];
        let mut bytes = [0x55; 32];
        let mut scan = CallerNameListScan::new(
            ObjectClass::NamedVariableList,
            scope,
            limits(4, 32),
            50,
            &mut slots,
            &mut bytes,
        )
        .unwrap();
        assert_eq!(scan.request(1).unwrap().object_scope, scope);
        assert_eq!(scan.request(1).unwrap().continue_after, None);
        assert!(scan.identifier(0).is_err());
        let mut wire = [0; 128];
        let n = response(7, &[b"z", b"middle"], true, &mut wire);
        scan.accept_response(7, 1, &wire[..n]).unwrap();
        wire.fill(0x66);
        assert_eq!(
            scan.request(1).unwrap().continue_after,
            Some(b"middle".as_slice())
        );
        assert_eq!(scan.usage().identifiers, 2);
        assert_eq!(scan.usage().name_bytes, 7);
        assert!(scan.identifier(0).is_err());
        let n = response(8, &[b"a-final"], false, &mut wire);
        scan.accept_response(8, 2, &wire[..n]).unwrap();
        wire.fill(0x77);
        assert_eq!(scan.state(), CallerNameListScanState::Complete);
        assert_eq!(scan.identifier(0).unwrap(), b"z");
        assert_eq!(scan.identifier(1).unwrap(), b"middle");
        assert_eq!(scan.identifier(2).unwrap(), b"a-final");
        assert_eq!(scan.usage().name_comparisons, 3);
        assert!(scan.identifier(3).is_err());
        scan.cancel();
        assert_eq!(scan.state(), CallerNameListScanState::Complete);
        assert!(scan.request(2).is_err());
    }
}
#[test]
fn rejected_pages_preserve_all_slots_bytes_usage_and_original_continuation() {
    for case in 0..8 {
        let mut slots = [CallerNameListSlot::EMPTY; 4];
        let mut bytes = [0x55; 32];
        let mut policy = limits(4, 32);
        match case {
            3 => policy.max_identifiers = 2,
            4 => policy.max_name_bytes = 2,
            5 => policy.max_pages = 2,
            6 => policy.max_name_comparisons = 1,
            _ => {}
        }
        {
            let mut scan = CallerNameListScan::new(
                ObjectClass::Journal,
                ObjectScope::AssociationSpecific,
                policy,
                50,
                &mut slots,
                &mut bytes,
            )
            .unwrap();
            let mut wire = [0; 128];
            let n = response(1, &[b"a"], true, &mut wire);
            scan.accept_response(1, 1, &wire[..n]).unwrap();
            let usage = scan.usage();
            let n = match case {
                0 => response(2, &[b"a"], false, &mut wire),
                1 => response(2, &[b"b", b"b"], false, &mut wire),
                2 => response(2, &[], true, &mut wire),
                3 | 6 => response(2, &[b"b", b"c"], false, &mut wire),
                4 => response(2, &[b"bb"], false, &mut wire),
                5 => response(2, &[b"b"], true, &mut wire),
                _ => response(3, &[b"b"], false, &mut wire),
            };
            assert!(scan.accept_response(2, 1, &wire[..n]).is_err());
            assert_eq!(scan.usage(), usage);
            assert_eq!(
                scan.request(1).unwrap().continue_after,
                Some(b"a".as_slice())
            );
        }
        assert_eq!(&bytes[..1], b"a");
        assert!(
            slots[1..]
                .iter()
                .all(|slot| *slot == CallerNameListSlot::EMPTY)
        );
        assert!(bytes[1..].iter().all(|byte| *byte == 0x55));
    }
}
#[test]
fn invalid_storage_deadline_cancellation_and_empty_final_are_explicit() {
    let mut slots = [CallerNameListSlot::EMPTY; 1];
    let mut bytes = [0x55; 8];
    assert!(
        CallerNameListScan::new(
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            limits(2, 8),
            50,
            &mut slots,
            &mut bytes
        )
        .is_err()
    );
    assert_eq!(slots, [CallerNameListSlot::EMPTY]);
    assert_eq!(bytes, [0x55; 8]);
    {
        let mut scan = CallerNameListScan::new(
            ObjectClass::Domain,
            ObjectScope::VmdSpecific,
            limits(1, 8),
            50,
            &mut slots,
            &mut bytes,
        )
        .unwrap();
        let mut wire = [0; 128];
        let n = response(1, &[], false, &mut wire);
        assert!(scan.accept_response(1, 50, &wire[..n]).is_err());
        assert_eq!(scan.usage(), CallerNameListScanUsage::default());
        scan.accept_response(1, 1, &wire[..n]).unwrap();
        assert_eq!(scan.state(), CallerNameListScanState::Complete);
        assert!(scan.identifier(0).is_err());
    }
    let mut scan = CallerNameListScan::new(
        ObjectClass::Domain,
        ObjectScope::VmdSpecific,
        limits(1, 8),
        50,
        &mut slots,
        &mut bytes,
    )
    .unwrap();
    scan.cancel();
    assert_eq!(scan.state(), CallerNameListScanState::Cancelled);
    assert!(scan.request(1).is_err());
}
