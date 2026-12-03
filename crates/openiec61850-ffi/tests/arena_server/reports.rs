//! Native frozen report admission while a confirmed request remains retained.
use super::*;
use openiec61850_mms::{
    caller_ied::report::{
        CallerIedReport, CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportMember,
        ReportClass, encode_ied_report_into,
    },
    variable_access::information_report::{
        InformationReportLimits, decode_information_report_borrowed,
    },
};
pub(super) fn limits() -> OpenIec61850ArenaReportProducerLimits {
    OpenIec61850ArenaReportProducerLimits {
        class_: 1,
        maximum_members: 1,
        maximum_fields: 16,
        maximum_depth: 8,
        maximum_nodes: 64,
        maximum_value_bytes: 128,
    }
}
pub(super) fn packet() -> Vec<u8> {
    let header = CallerIedReportHeader {
        report_id: "r",
        class: ReportClass::Unbuffered,
        options: [0x40, 0],
        sequence: Some(37),
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 1,
    };
    let values = [CallerReportMember {
        index: 0,
        reference: None,
        value: BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
        reason: None,
    }];
    let mut bytes = [0; 256];
    let n = no_alloc(|| {
        encode_ied_report_into(
            header,
            &values,
            &mut [0; 1],
            CallerIedReportEncodeLimits::default(),
            &mut bytes,
        )
    })
    .unwrap();
    bytes[..n].to_vec()
}
#[test]
fn native_report_distinguishes_size_refusal_from_transmit_backpressure() {
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    connect_server(arena, length, &mut driver, &mut peer, true);
    let report = packet();
    let queue = |bytes| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(arena, length, 1, span(bytes), limits())
        })
    };
    assert_eq!(queue(&[0; 2048]), OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert_ne!(poll(arena, length, &mut driver).transmit_idle, 0);
    assert_eq!(driver.backend.tx, [] as [u8; 0]);
    let admitted = (0..2048)
        .find(|_| {
            let status = queue(&report);
            assert!(matches!(status, 0 | OPENIEC61850_STATUS_INVALID_STATE));
            status != 0
        })
        .expect("the bounded transmit queue must fill");
    assert!(admitted > 0);
    let mut wire = drain_server(arena, length, &mut driver);
    for _ in 0..admitted {
        let event = loop {
            peer.acse_mut()
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .framing_mut()
                .pump_receive(&mut wire, context())
                .unwrap();
            if let Some(event) = peer.process_next::<Infallible>(1).unwrap() {
                break event;
            }
            assert!(wire.offset < wire.bytes.len());
        };
        let BorrowedMmsEvent::Data(data) = event else {
            panic!("expected an admitted report");
        };
        assert_eq!(data, report);
    }
    assert_eq!(wire.offset, wire.bytes.len());
    assert_eq!(queue(&report), 0);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        0
    );
}

#[test]
fn native_report_is_copied_without_io_or_consuming_pending_request() {
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    connect_server(arena, length, &mut driver, &mut peer, true);
    peer.queue_identify::<Infallible>(7, 50).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(arena, length, &mut driver, 2);
    let mut source = packet();
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(arena, length, 1, span(&[0]), limits())
        }),
        3
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(
                arena,
                length,
                1,
                OpenIec61850Bytes {
                    data: arena.cast(),
                    length: 1,
                },
                limits(),
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(arena, length, 1, span(&source), limits())
        }),
        0
    );
    assert_eq!(driver.backend.calls, calls);
    source.fill(0);
    let mut wire = drain_server(arena, length, &mut driver);
    let BorrowedMmsEvent::Data(data) = super::super::event(&mut peer, &mut wire) else {
        panic!()
    };
    let report =
        decode_information_report_borrowed(data, InformationReportLimits::default()).unwrap();
    assert_eq!(
        CallerIedReport::decode(report, ReportClass::Unbuffered, 1)
            .unwrap()
            .sequence,
        Some(37)
    );
    let mut handler = Handler {
        calls: 0,
        fail: 0,
        wrong: false,
        large: false,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch(
                arena,
                length,
                1,
                Some(identify),
                ptr::from_mut(&mut handler).cast(),
            )
        }),
        0
    );
    assert_eq!(handler.calls, 1);
    let mut wire = drain_server(arena, length, &mut driver);
    assert!(matches!(
        super::super::event(&mut peer, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        peer.accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        7
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        0
    );
}
