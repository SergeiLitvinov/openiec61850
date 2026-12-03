//! Native retained-history capture, relocation and real caller-server reconnect with zero allocations.
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "Keep original regions and full lifecycle/rejection assertions together"
)]
use super::*;
#[path = "brcb_history/group.rs"]
mod grouped;
#[path = "brcb_history/publication.rs"]
mod model_publication;
use openiec61850_mms::{
    caller_ied::report::{CallerIedReport, CallerReportMember},
    variable_access::information_report::decode_information_report_borrowed,
};
pub(super) fn config(records: usize) -> OpenIec61850ArenaBrcbHistoryConfig {
    OpenIec61850ArenaBrcbHistoryConfig {
        maximum_records: records,
        maximum_record_bytes: 1024,
        seed: 11,
        encoding: OpenIec61850ArenaReportProducerLimits {
            class_: 2,
            maximum_members: 2,
            maximum_fields: 32,
            maximum_depth: 8,
            maximum_nodes: 64,
            maximum_value_bytes: 128,
        },
    }
}
pub(super) fn memory(records: usize) -> (Vec<u128>, OpenIec61850ArenaBrcbHistoryRef) {
    let mut layout = OpenIec61850ArenaBrcbHistoryLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_layout(config(records), &raw mut layout)
        }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let region = OpenIec61850ArenaBrcbHistoryRef {
        arena: memory.as_mut_ptr().cast(),
        length: layout.bytes,
    };
    (memory, region)
}
pub(super) fn inspect(h: OpenIec61850ArenaBrcbHistoryRef) -> OpenIec61850ArenaBrcbHistoryInfo {
    let mut info = OpenIec61850ArenaBrcbHistoryInfo::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_inspect(h, &raw mut info) }),
        0
    );
    info
}
fn logical(value: u8) -> ([u8; 1024], usize) {
    logical_bytes(value, &[value; 50])
}
fn logical_bytes(value: u8, bytes: &[u8]) -> ([u8; 1024], usize) {
    let time = [0, 0, 0, value, 0, 0];
    let header = CallerIedReportHeader {
        report_id: "report",
        class: ReportClass::Buffered,
        options: [0x7b, 0x80],
        sequence: Some(0),
        timestamp: Some(&time),
        data_set: Some("LD/set"),
        buffer_overflow: Some(false),
        entry_id: Some(&[0; 8]),
        configuration_revision: Some(7),
        subsequence: None,
        more_segments: false,
        member_count: 2,
    };
    let members = core::array::from_fn::<_, 2, _>(|index| CallerReportMember {
        index,
        reference: None,
        reason: Some(0x40),
        value: BorrowedAccessResult::Success(BorrowedData::OctetString(bytes)),
    });
    let mut output = [0; 1024];
    let size = encode_ied_report_into(
        header,
        &members,
        &mut [0],
        CallerIedReportEncodeLimits::default(),
        &mut output,
    )
    .unwrap();
    (output, size)
}
fn capture(h: OpenIec61850ArenaBrcbHistoryRef, value: u8) -> [u8; 8] {
    let (bytes, n) = logical(value);
    let mut entry = OpenIec61850ArenaBrcbEntry::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_capture(
                h,
                span(&bytes[..n]),
                span(&[0, 0, 0, value, 0, 0]),
                &raw mut entry,
            )
        }),
        0
    );
    entry.entry_id
}
#[test]
fn native_history_capture_and_relocation_refusals_preserve_both_regions_then_transfer_ownership() {
    let mut bad = config(2);
    bad.encoding.class_ = 1;
    let mut layout = OpenIec61850ArenaBrcbHistoryLayout {
        bytes: 71,
        alignment: 13,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_layout(bad, &raw mut layout) }),
        1
    );
    assert_eq!((layout.bytes, layout.alignment), (71, 13));
    let (mut original, h) = memory(2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(h, config(2)) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(h, config(2)) }),
        6
    );
    let first = capture(h, 1);
    let second = capture(h, 2);
    let (mut new_memory, replacement) = memory(4);
    let (mut small_memory, small) = memory(1);
    let untouched = new_memory.clone();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_relocate(h, h, 2) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_relocate(h, small, 1) }),
        4
    );
    assert!(small_memory.iter().all(|&v| v == 0));
    let short = OpenIec61850ArenaBrcbHistoryRef {
        length: replacement.length - 1,
        ..replacement
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_relocate(h, short, 4) }),
        1
    );
    new_memory[0] = 1;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_relocate(h, replacement, 4) }),
        6
    );
    new_memory[0] = 0;
    assert_eq!(new_memory, untouched);
    assert_eq!(inspect(h).records, 2);
    let mut entry = OpenIec61850ArenaBrcbEntry {
        entry_id: [0xa5; 8],
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_capture(h, span(&[0]), span(&[0; 6]), &raw mut entry)
        }),
        3
    );
    assert_eq!(entry.entry_id, [0xa5; 8]);
    let (valid, n) = logical(3);
    let alias = h.arena.cast::<OpenIec61850ArenaBrcbEntry>();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_capture(h, span(&valid[..n]), span(&[0; 6]), alias)
        }),
        1
    );
    assert_eq!(inspect(h).next_entry_id, 13u64.to_be_bytes());
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_relocate(h, replacement, 4) }),
        0
    );
    let mut retired_info = OpenIec61850ArenaBrcbHistoryInfo::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_inspect(h, &raw mut retired_info,) }),
        6
    );
    original.fill(u128::MAX); // Proves new runtime owns no original-region references.
    assert_eq!(
        (inspect(replacement).records, inspect(replacement).capacity),
        (2, 4)
    );
    assert_eq!(capture(replacement, 3), 13u64.to_be_bytes());
    assert_eq!(capture(replacement, 4), 14u64.to_be_bytes());
    assert_eq!(capture(replacement, 5), 15u64.to_be_bytes());
    assert_eq!(
        (inspect(replacement).records, inspect(replacement).lost),
        (4, 1)
    );
    assert_ne!(first, second);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(replacement) }),
        0
    );
    new_memory.fill(0);
    small_memory.fill(0);
}
pub(in crate::server_arena) fn exchange_history(
    server: *mut c_void,
    length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    history: OpenIec61850ArenaBrcbHistoryRef,
    driver: &mut Driver,
    peer: &mut openiec61850_mms::runner::BorrowedMmsRunner<'_, '_>,
    request: &[u8],
    owner: OpenIec61850ArenaServerRcbAssociation,
    principal: &[u8],
) -> Vec<u8> {
    exchange_history_at(
        server, length, rcb, rcb_length, history, driver, peer, request, owner, principal, 1,
    )
}
pub(in crate::server_arena) fn exchange_history_at(
    server: *mut c_void,
    length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    history: OpenIec61850ArenaBrcbHistoryRef,
    driver: &mut Driver,
    peer: &mut openiec61850_mms::runner::BorrowedMmsRunner<'_, '_>,
    request: &[u8],
    owner: OpenIec61850ArenaServerRcbAssociation,
    principal: &[u8],
    now: u64,
) -> Vec<u8> {
    peer.queue_data::<Infallible>(request).unwrap();
    driver.backend.rx = drain(peer, 1);
    until(server, length, driver, 2);
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_rcb_history(
                server,
                length,
                now,
                rcb,
                rcb_length,
                history,
                span(principal),
                OpenIec61850ArenaServerRcbPolicy {
                    association: owner,
                    ..policy(7)
                },
            )
        }),
        0
    );
    assert_eq!(driver.backend.calls, calls);
    let mut wire = drain_server_at(server, length, driver, now);
    let BorrowedMmsEvent::Data(bytes) = super::super::super::event(peer, &mut wire) else {
        panic!()
    };
    bytes.to_vec()
}
fn write(
    names: &[ObjectName<'_>],
    values: &[BorrowedData<'_>],
    invoke: u32,
) -> ([u8; 1024], usize) {
    let mut bytes = [0; 1024];
    let size = encode_write_request_into(
        invoke,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                names,
            )),
            values: BorrowedDataValues::from_slice(values),
        },
        &mut bytes,
    )
    .unwrap();
    (bytes, size)
}
#[test]
fn native_history_real_mms_reconnect_reservation_segment_pressure_and_relocation() {
    let mut c = rcb_config();
    c.class_ = 2;
    c.sequence = 0;
    c.options = [0x7b, 0xc0];
    let (mut rcb_memory, rl) = rcb(c);
    let r = rcb_memory.as_mut_ptr().cast();
    let (mut original, mut h) = memory(3);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(h, config(3)) }),
        0
    );
    let first = capture(h, 1);
    let second = capture(h, 2);
    let (mut larger, replacement) = memory(5);
    let mut model = model_publication::Model::new();
    let reserve = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$BR$r1$ResvTms",
    };
    let enable = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$BR$r1$RptEna",
    };
    let entry = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$BR$r1$EntryID",
    };
    for generation in 1..=2 {
        let owner = OpenIec61850ArenaServerRcbAssociation {
            generation,
            ..OWNER
        };
        let (mut server_memory, sl) = arena();
        let server = server_memory.as_mut_ptr().cast();
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer =
            client_with_receive_detail(&mut lower, &mut upper, true, 100, 512, Some(170));
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        if generation == 2 {
            model.attempt(server, sl, h, 4, 6);
            model.attempt(server, sl, h, 5, 0);
        }
        let (bytes, n) = write(
            &[reserve, enable],
            &[BorrowedData::Integer(60), BorrowedData::Boolean(true)],
            7,
        );
        if generation == 2 {
            let refused = exchange_history(
                server,
                sl,
                r,
                rl,
                h,
                &mut driver,
                &mut peer,
                &bytes[..n],
                owner,
                b"different",
            );
            assert_eq!(decode_confirmed_error(&refused).unwrap().invoke_id, 7);
            assert_eq!(inspect(h).enabled, 0);
            let (bad, size) = write(&[entry], &[BorrowedData::OctetString(&[0xff; 8])], 8);
            let refused = exchange_history(
                server,
                sl,
                r,
                rl,
                h,
                &mut driver,
                &mut peer,
                &bad[..size],
                owner,
                b"stable",
            );
            assert_eq!(decode_confirmed_error(&refused).unwrap().invoke_id, 8);
        }
        let response = exchange_history(
            server,
            sl,
            r,
            rl,
            h,
            &mut driver,
            &mut peer,
            &bytes[..n],
            owner,
            b"stable",
        );
        assert_eq!(
            decode_write_response_borrowed(&response)
                .unwrap()
                .1
                .iter()
                .count(),
            2
        );
        assert_eq!(inspect(h).enabled, 1);
        if generation == 1 {
            model.attempt(server, sl, h, 5, 6);
            // Present the original history owner with a transport that cannot carry even
            // one member. The caller-supplied owner is trusted by this low-level API.
            let (mut narrow_memory, narrow_length) = arena();
            let narrow = narrow_memory.as_mut_ptr().cast();
            let (mut narrow_storage, mut narrow_upper) = (Storage::new(), Upper::new());
            let mut narrow_peer = client_with_receive_detail(
                &mut narrow_storage,
                &mut narrow_upper,
                true,
                100,
                512,
                Some(64),
            );
            let mut narrow_driver = super::driver();
            connect_server(
                narrow,
                narrow_length,
                &mut narrow_driver,
                &mut narrow_peer,
                true,
            );
            let mut refused = OpenIec61850ArenaBrcbDelivery {
                present: 99,
                ..Default::default()
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_queue_brcb_history(
                        narrow,
                        narrow_length,
                        1,
                        h,
                        owner,
                        0x7bc0,
                        &raw mut refused,
                    )
                }),
                OPENIEC61850_STATUS_RESOURCE_LIMIT
            );
            assert_eq!(refused.present, 99);
            assert_ne!(
                poll(narrow, narrow_length, &mut narrow_driver).transmit_idle,
                0
            );
            assert_eq!(narrow_driver.backend.tx, [] as [u8; 0]);
            assert_eq!(
                unsafe { openiec61850_arena_server_deinit(narrow, narrow_length) },
                0
            );
        }
        // Fill the actual lower queue without advancing the retained-history cursor.
        let (filler, size) = logical_bytes(9, &[9]);
        let mut queued = 0;
        for _ in 0..64 {
            let status = no_alloc(|| unsafe {
                openiec61850_arena_server_queue_report(
                    server,
                    sl,
                    1,
                    span(&filler[..size]),
                    config(3).encoding,
                )
            });
            if status != 0 {
                break;
            }
            queued += 1;
        }
        assert!((1..64).contains(&queued));
        let mut refused = OpenIec61850ArenaBrcbDelivery {
            present: 99,
            ..Default::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_queue_brcb_history(
                    server,
                    sl,
                    1,
                    h,
                    owner,
                    0x7bc0,
                    &raw mut refused,
                )
            }),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(refused.present, 99);
        let mut wire = drain_server(server, sl, &mut driver);
        let mut received = 0;
        while wire.offset < wire.bytes.len() {
            peer.acse_mut()
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .framing_mut()
                .pump_receive(&mut wire, super::super::super::context())
                .unwrap();
            if let Some(event) = peer.process_next::<Infallible>(1).unwrap() {
                assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                received += 1;
            }
        }
        assert_eq!(received, queued);
        let count = if generation == 1 { 3 } else { 2 };
        for position in 0..count {
            let mut delivered = OpenIec61850ArenaBrcbDelivery::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_queue_brcb_history(
                        server,
                        sl,
                        1,
                        h,
                        owner,
                        0x7bc0,
                        &raw mut delivered,
                    )
                }),
                0
            );
            assert_eq!(delivered.present, 1);
            let sentinel = delivered.entry_id;
            let mut wire = drain_server(server, sl, &mut driver);
            let BorrowedMmsEvent::Data(bytes) = super::super::super::event(&mut peer, &mut wire)
            else {
                panic!()
            };
            let report = CallerIedReport::decode(
                decode_information_report_borrowed(bytes, openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).unwrap(),
                ReportClass::Buffered,
                2,
            )
            .unwrap();
            let expected = if generation == 1 && position < 2 {
                first
            } else {
                second
            };
            assert_eq!(report.entry_id, Some(expected));
            assert_eq!(sentinel, expected);
            assert_eq!(
                report.subsequence,
                Some(u16::try_from(position % 2).unwrap())
            );
            assert_eq!(report.more_segments, position % 2 == 0);
            assert_eq!(report.members().count(), 1);
            let expected_value = if expected == first { 1 } else { 2 };
            assert_eq!(
                report.members().next().unwrap().value,
                BorrowedAccessResult::Success(BorrowedData::OctetString(&[expected_value; 50]))
            );
            if generation == 1 && position == 0 {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_brcb_history_relocate(h, replacement, 5)
                    }),
                    0
                );
                original.fill(u128::MAX);
                h = replacement;
            }
        }
        if generation == 2 {
            let mut idle = OpenIec61850ArenaBrcbDelivery::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_queue_brcb_history(
                        server,
                        sl,
                        1,
                        h,
                        owner,
                        0x7bc0,
                        &raw mut idle,
                    )
                }),
                0
            );
            assert_eq!(idle.present, 0);
        }
        let stale = OpenIec61850ArenaServerRcbAssociation {
            generation: 99,
            ..OWNER
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_history_disconnect(
                    r,
                    rl,
                    h,
                    span(b"stable"),
                    stale,
                    u64::MAX,
                )
            }),
            0
        );
        assert_eq!(inspect(h).enabled, 1);
        if generation == 2 {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_brcb_history_expire(h, 2) }),
                0
            );
            // Sampling still accepts time 1; history must veto BOTH original retirements.
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_history_disconnect(
                        r,
                        rl,
                        h,
                        span(b"stable"),
                        owner,
                        1,
                    )
                }),
                6
            );
            assert_eq!(inspect(h).enabled, 1);
            assert_eq!(info(r, rl).enabled, 1);
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_brcb_history_expire(h, 1) }),
                6
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_history_disconnect(
                    r,
                    rl,
                    h,
                    span(b"stable"),
                    owner,
                    0,
                )
            }),
            6
        );
        assert_eq!(inspect(h).enabled, 1);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_history_disconnect(
                    r,
                    rl,
                    h,
                    span(b"stable"),
                    owner,
                    generation,
                )
            }),
            0
        );
        assert_eq!(inspect(h).enabled, 0);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
    }
    assert_eq!(inspect(h).records, 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(h) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }),
        0
    );
    larger.fill(0);
    model.clear();
}

#[path = "brcb_history/lifecycle.rs"]
mod lifecycle;
