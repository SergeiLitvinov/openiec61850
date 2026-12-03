//! Native original RCB GI/BufTm capture uses shared model/window/history transactions.
use super::super::brcb_history_api as history;
use super::*;
#[path = "brcb_capture/named.rs"]
mod named;
fn drain_at(server: *mut c_void, length: usize, driver: &mut Driver, now: u64) -> Wire {
    for _ in 0..10000 {
        let io = OpenIec61850ArenaServerIo {
            context: ptr::from_mut(driver).cast(),
            receive: Some(recv),
            transmit: Some(send),
        };
        let mut event = OpenIec61850ArenaServerEvent::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_poll(server, length, io, now, 0, &raw mut event)
            }),
            0
        );
        if event.transmit_idle != 0 && !driver.backend.tx.is_empty() {
            let bytes = driver.backend.tx.clone();
            driver.backend.tx.clear();
            return Wire {
                bytes,
                chunk: 1,
                ..Default::default()
            };
        }
    }
    panic!("bounded original server drain")
}
#[test]
fn native_due_history_capture_preserves_causes_on_refusal_and_freezes_original_buftm_values() {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut model_memory, ml) = model_api::model();
    let model = model_memory.as_mut_ptr().cast();
    let mut rcb_profile = rcb_config();
    rcb_profile.class_ = 2;
    rcb_profile.sequence = 0;
    rcb_profile.buffer_time_ms = 5;
    rcb_profile.options = [0x7b, 0x80];
    let (mut rmem, rl) = rcb(rcb_profile);
    let r = rmem.as_mut_ptr().cast();
    let (mut history_memory, h) = history::memory(3);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(h, history::config(3)) }),
        0
    );
    let (mut small_history, short) = history::memory(3);
    let mut bad_config = history::config(3);
    bad_config.encoding.maximum_fields = 2;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(short, bad_config) }),
        0
    );
    let (mut event_memory, el) = workspace();
    let bindings = bindings();
    let e = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: None,
        lcb_group: None,
        lcb: None,
        association: 7,
        journal: None,
        group: None,
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb: r,
        rcb_length: rl,
        events: OpenIec61850ArenaEventStaging {
            arena: event_memory.as_mut_ptr().cast(),
            length: el,
            bindings: bindings.as_ptr(),
            count: 1,
        },
    };
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$ResvTms",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$RptEna",
        },
    ];
    let mut request = [0; 1024];
    let n = encode_write_request_into(
        7,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&[
                BorrowedData::Integer(60),
                BorrowedData::Boolean(true),
            ]),
        },
        &mut request,
    )
    .unwrap();
    let response = history::exchange_history(
        server,
        sl,
        r,
        rl,
        h,
        &mut driver,
        &mut peer,
        &request[..n],
        OWNER,
        b"stable",
    );
    assert!(decode_write_response_borrowed(&response).is_ok());
    let gi = [OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 }];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(r, rl, OWNER, 1, gi.as_ptr(), 1)
        }),
        0
    );
    let (mut scratch, wl) = snapshots_api::workspace();
    let mut members = snapshots_api::snapshot_members();
    let mut plan = OpenIec61850ArenaBrcbCapturePlan {
        model,
        model_length: ml,
        workspace: scratch.as_mut_ptr().cast(),
        workspace_length: wl,
        members: members.as_ptr(),
        count: 2,
        time: [0, 0, 0, 1, 0, 0],
    };
    let mut result = OpenIec61850ArenaBrcbCapture {
        kind: 77,
        ..Default::default()
    };
    let capture = |h, now, p, result: &mut OpenIec61850ArenaBrcbCapture| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_history(r, rl, OWNER, now, h, p, result)
        })
    };
    members[1].index = 0;
    plan.members = members.as_ptr();
    assert_eq!(capture(h, 1, plan, &mut result), 1);
    assert_eq!(result.kind, 77);
    members[1].index = 1;
    members[1].item = span(b"missing");
    plan.members = members.as_ptr();
    assert_eq!(capture(h, 1, plan, &mut result), 4);
    assert_eq!(
        (
            result.kind,
            info(r, rl).sequence,
            history::inspect(h).records
        ),
        (77, 0, 0)
    );
    members[1].item = span(b"b");
    plan.members = members.as_ptr();
    assert_eq!(members[1].item.length, 1);
    assert_eq!(capture(short, 1, plan, &mut result), 4);
    assert_eq!(
        (
            result.kind,
            info(r, rl).sequence,
            history::inspect(short).records
        ),
        (77, 0, 0)
    );
    assert_eq!(capture(h, 1, plan, &mut result), 0);
    assert_eq!(
        (result.kind, result.reason, info(r, rl).sequence),
        (1, 4, 1)
    );
    let first = result.entry_id;
    // Freeze false in the original change window, then change the current model back to true.
    let response = exchange(&e, &mut driver, &mut peer, &write(8, false), 2, true);
    assert!(decode_write_response_borrowed(&response).is_ok());
    assert_eq!(info(r, rl).pending_members, 1);
    let response = exchange(&e, &mut driver, &mut peer, &write(9, true), 2, false);
    assert!(decode_write_response_borrowed(&response).is_ok());
    assert!(current(&e));
    assert_eq!(capture(h, 1, plan, &mut result), 0);
    assert_eq!(result.kind, 0);
    assert_eq!((info(r, rl).pending_members, info(r, rl).sequence), (1, 1));
    plan.time = [0, 0, 0, 6, 0, 0];
    result.kind = 77;
    assert_eq!(capture(short, 6, plan, &mut result), 4);
    assert_eq!(
        (
            result.kind,
            info(r, rl).pending_members,
            info(r, rl).sequence
        ),
        (77, 1, 1)
    );
    assert_eq!(capture(h, 6, plan, &mut result), 0);
    assert_eq!(
        (
            result.kind,
            result.reason,
            info(r, rl).pending_members,
            info(r, rl).sequence
        ),
        (2, 0x50, 0, 2)
    );
    assert_eq!(history::inspect(h).records, 2);
    for (index, id) in [first, result.entry_id].into_iter().enumerate() {
        let mut delivery = OpenIec61850ArenaBrcbDelivery::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_queue_brcb_history(
                    server,
                    sl,
                    6,
                    h,
                    OWNER,
                    0x7b80,
                    &raw mut delivery,
                )
            }),
            0
        );
        assert_eq!(delivery.entry_id, id);
        let mut wire = drain_at(server, sl, &mut driver, 6);
        let BorrowedMmsEvent::Data(bytes) = super::super::super::super::event(&mut peer, &mut wire)
        else {
            panic!()
        };
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(bytes, InformationReportLimits::default()).unwrap(),
            ReportClass::Buffered,
            2,
        )
        .unwrap();
        assert_eq!(report.entry_id, Some(id));
        assert_eq!(report.members().count(), if index == 0 { 2 } else { 1 });
        for member in report.members() {
            assert_eq!(
                member.value,
                BorrowedAccessResult::Success(BorrowedData::Boolean(index == 0))
            );
            assert_eq!(member.reason, Some(if index == 0 { 4 } else { 0x50 }));
        }
    }
    for h in [h, short] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(h) }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_deinit(plan.workspace, wl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(e.events.arena, el) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
    history_memory.fill(0);
    small_history.fill(0);
}
