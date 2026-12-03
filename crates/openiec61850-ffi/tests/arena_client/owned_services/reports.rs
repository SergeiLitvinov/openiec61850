//! Count creation and validate parent/child ownership without I/O during destruction.
use super::*;
use openiec61850_mms::variable_access::{
    BorrowedNamedVariableListAttributes, encode_get_named_variable_list_attributes_response_into,
};

pub(super) fn capture_and_allocate(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    class: u32,
    id: &mut u32,
) {
    let mut m = OpenIec61850ArenaRcbMetadataProgress::default();
    let budget = OpenIec61850ArenaRcbMetadataConfig {
        maximum_members: 1,
        maximum_total_bytes: 4096,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_rcb_metadata_begin(c.raw, 1, 60, budget, &raw mut m)
        }),
        0
    );
    while m.phase != 5 {
        let invoke = *id;
        *id += 1;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_client_rcb_metadata_next(c.raw, 1, invoke, &raw mut m)
            }),
            0
        );
        let mut wire = c.drain();
        let BorrowedMmsEvent::Data(_) = event(peer, &mut wire) else {
            panic!()
        };
        let mut bytes = [0; 512];
        let n = if m.phase == 4 {
            let variables = [BorrowedVariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$ST$Mod$stVal",
                },
                alternate_access: None,
            }];
            encode_get_named_variable_list_attributes_response_into(
                invoke,
                BorrowedNamedVariableListAttributes {
                    deletable: false,
                    variables: BorrowedVariables::from_slice(&variables),
                },
                VariableAccessLimits::default(),
                &mut bytes,
            )
            .unwrap()
        } else {
            let value = match m.phase {
                1 => BorrowedData::VisibleString(b"report"),
                2 => BorrowedData::VisibleString(b"LD/LLN0$events"),
                3 => BorrowedData::Unsigned(9),
                _ => panic!(),
            };
            encode_read_response_into(
                invoke,
                BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(value)]),
                &mut bytes,
            )
            .unwrap()
        };
        c.reply(peer, &bytes[..n]);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_client_rcb_metadata_accept(c.raw, 1, &raw mut m) }),
            0
        );
    }
    assert_eq!((m.member_count, m.configuration_revision), (1, 9));
    allocate(c, class);
}
fn allocate(c: &mut Client, class: u32) {
    let budget = OpenIec61850ArenaReportConfig {
        class,
        maximum_pdu: 1024,
        maximum_segments: 2,
        maximum_members: 1,
        maximum_total_bytes: 2048,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_report_create(c.raw, 1, budget, c.raw.cast()) }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let first = create(c, budget);
    let second = create(c, budget);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_destroy(first) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let mut event = OpenIec61850ArenaReportEvent::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_reset(second, 0, &raw mut event) }),
        0
    );
    assert_eq!(event.state, 0);
    let mut deadline = 99;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_partial_deadline(second, &raw mut deadline) }),
        0
    );
    assert_eq!(deadline, 0);
    let calls = c.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_destroy(second) }),
        0
    );
    assert_eq!(c.backend.calls, calls);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_destroy(core::ptr::null_mut()) }),
        0
    );
}
fn create(c: &mut Client, budget: OpenIec61850ArenaReportConfig) -> *mut OpenIec61850Report {
    let mut report = core::ptr::null_mut();
    ALLOCATIONS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let status = unsafe { openiec61850_client_report_create(c.raw, 1, budget, &raw mut report) };
    COUNTING.with(|v| v.set(false));
    assert_eq!(status, 0);
    assert_eq!(ALLOCATIONS.with(core::cell::Cell::get), 1);
    assert!(!report.is_null());
    report
}
