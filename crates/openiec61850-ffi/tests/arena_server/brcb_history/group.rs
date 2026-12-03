//! Group validation, actual independent destination pressure, retained fairness and shared servers.
use super::*;

fn drain_filler(
    server: (*mut c_void, usize),
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    queued: usize,
) {
    let mut wire = drain_server(server.0, server.1, driver);
    let mut received = 0;
    while wire.offset < wire.bytes.len() {
        peer.acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(&mut wire, super::super::super::super::context())
            .unwrap();
        if let Some(event) = peer.process_next::<Infallible>(1).unwrap() {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            received += 1;
        }
    }
    assert_eq!(received, queued);
}

#[test]
fn grouped_history_delivery_yields_blocked_destinations_and_preflights_late_alias_owner_clock_errors()
 {
    let mut c = rcb_config();
    c.class_ = 2;
    c.sequence = 0;
    c.options = [0x7b, 0xc0];
    let mut connections = [arena(), arena()];
    let servers = connections
        .each_mut()
        .map(|(m, n)| (m.as_mut_ptr().cast::<c_void>(), *n));
    let mut rcbs = [rcb(c), rcb(c)];
    let rcb_regions = rcbs
        .each_mut()
        .map(|(m, n)| (m.as_mut_ptr().cast::<c_void>(), *n));
    let histories = [memory(3), memory(3)];
    let refs = histories.each_ref().map(|(_, h)| *h);
    let mut lower = vec![Storage::new(), Storage::new()].into_boxed_slice();
    let mut upper = [Upper::new(), Upper::new()];
    let mut peers: Vec<_> = lower
        .iter_mut()
        .zip(upper.iter_mut())
        .map(|(l, u)| client_with_receive_detail(l, u, true, 100, 512, Some(170)))
        .collect();
    let mut drivers = [driver(), driver()];
    let reserve = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$BR$r1$ResvTms",
    };
    let enable = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$BR$r1$RptEna",
    };
    let (request, size) = write(
        &[reserve, enable],
        &[BorrowedData::Integer(60), BorrowedData::Boolean(true)],
        7,
    );
    for index in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(refs[index], config(3)) }),
            0
        );
        capture(refs[index], u8::try_from(index + 1).unwrap());
        let (server, length) = servers[index];
        let (r, rl) = rcb_regions[index];
        connect_server(server, length, &mut drivers[index], &mut peers[index], true);
        let response = exchange_history(
            server,
            length,
            r,
            rl,
            refs[index],
            &mut drivers[index],
            &mut peers[index],
            &request[..size],
            OWNER,
            b"stable",
        );
        assert!(decode_write_response_borrowed(&response).is_ok());
    }
    let mut layout = OpenIec61850ArenaBrcbHistoryLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_scheduler_layout(2, &raw mut layout) }),
        0
    );
    let mut scheduler = vec![0u128; layout.bytes.div_ceil(16)];
    let arena = scheduler.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_scheduler_init(arena, layout.bytes, 2) }),
        0
    );
    let mut targets = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaBrcbDestination {
        history: refs[i],
        server: servers[i].0,
        server_length: servers[i].1,
        association: OWNER,
        options: 0x7bc0,
    });
    let mut result = OpenIec61850ArenaBrcbSchedule {
        kind: 99,
        ..Default::default()
    };
    let step = |targets: &[OpenIec61850ArenaBrcbDestination],
                now,
                result: &mut OpenIec61850ArenaBrcbSchedule| {
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_scheduler_step(
                arena,
                layout.bytes,
                now,
                targets.as_ptr(),
                targets.len(),
                result,
            )
        })
    };
    targets[1].association.generation = 99;
    assert_eq!(step(&targets, 1, &mut result), 6);
    assert_eq!(result.kind, 99);
    targets[1].association = OWNER;
    let saved = targets[1];
    targets[1].history = targets[0].history;
    assert_eq!(step(&targets, 1, &mut result), 1);
    assert_eq!(result.kind, 99);
    targets[1] = saved;
    targets[1].server_length -= 1;
    assert_eq!(step(&targets, 1, &mut result), 6);
    assert_eq!(result.kind, 99);
    targets[1] = saved;
    // Both destinations are full. Refusal rotates across them without consuming history.
    let (filler, n) = logical_bytes(9, &[9]);
    let queued = servers.map(|(server, length)| {
        let mut queued = 0;
        for _ in 0..64 {
            if no_alloc(|| unsafe {
                openiec61850_arena_server_queue_report(
                    server,
                    length,
                    1,
                    span(&filler[..n]),
                    config(3).encoding,
                )
            }) != 0
            {
                break;
            }
            queued += 1;
        }
        assert!((1..64).contains(&queued));
        queued
    });
    for stream in [0, 1, 0, 1] {
        assert_eq!(
            step(&targets, 1, &mut result),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            (
                result.kind,
                result.stream,
                result.status,
                result.delivery.present
            ),
            (2, stream, OPENIEC61850_STATUS_INVALID_STATE, 0)
        );
    }
    // Only server 1 recovers; server 0 must not prevent either retained segment.
    drain_filler(servers[1], &mut drivers[1], &mut peers[1], queued[1]);
    for subsequence in 0..2 {
        assert_ne!(step(&targets, 1, &mut result), 0);
        assert_eq!((result.kind, result.stream), (2, 0));
        assert_eq!(step(&targets, 1, &mut result), 0);
        assert_eq!((result.kind, result.stream), (1, 1));
        let mut wire = drain_server(servers[1].0, servers[1].1, &mut drivers[1]);
        let BorrowedMmsEvent::Data(bytes) =
            super::super::super::super::event(&mut peers[1], &mut wire)
        else {
            panic!()
        };
        let report = CallerIedReport::decode(decode_information_report_borrowed(bytes,
            openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).unwrap(), ReportClass::Buffered, 2).unwrap();
        assert_eq!(report.subsequence, Some(subsequence));
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::OctetString(&[2; 50]))
        );
    }
    drain_filler(servers[0], &mut drivers[0], &mut peers[0], queued[0]);
    for subsequence in 0..2 {
        assert_eq!(step(&targets, 1, &mut result), 0);
        assert_eq!((result.kind, result.stream), (1, 0));
        let mut wire = drain_server(servers[0].0, servers[0].1, &mut drivers[0]);
        let BorrowedMmsEvent::Data(bytes) =
            super::super::super::super::event(&mut peers[0], &mut wire)
        else {
            panic!("retained report segment");
        };
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(
                bytes,
                openiec61850_mms::variable_access::information_report::InformationReportLimits::default(),
            ).unwrap(),
            ReportClass::Buffered,
            2,
        ).unwrap();
        assert_eq!(report.subsequence, Some(subsequence));
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::OctetString(&[1; 50]))
        );
    }
    result.kind = 99;
    assert_eq!(step(&targets, 0, &mut result), 6);
    assert_eq!(result.kind, 99);
    assert_eq!(step(&targets, 1, &mut result), 0);
    assert_eq!(result.kind, 0);
    // Several histories may share the exact same destination server; no duplicate owners.
    capture(refs[0], 1);
    capture(refs[1], 2);
    targets[1].server = targets[0].server;
    targets[1].server_length = targets[0].server_length;
    for expected in [1, 0] {
        assert_eq!(step(&targets, 1, &mut result), 0);
        assert_eq!((result.kind, result.stream), (1, expected));
        let mut wire = drain_server(servers[0].0, servers[0].1, &mut drivers[0]);
        assert!(matches!(
            super::super::super::super::event(&mut peers[0], &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
    }
    // A permanently undersized destination also yields its turn. Restore the route
    // and check that its next segment still belongs to the same retained entry.
    let (mut narrow_memory, narrow_length) = super::arena();
    let narrow = narrow_memory.as_mut_ptr().cast();
    let mut narrow_driver = driver();
    let (mut narrow_lower, mut narrow_upper) = (Storage::new(), Upper::new());
    let mut narrow_peer = client_with_receive_detail(
        &mut narrow_lower,
        &mut narrow_upper,
        true,
        100,
        512,
        Some(64),
    );
    connect_server(
        narrow,
        narrow_length,
        &mut narrow_driver,
        &mut narrow_peer,
        true,
    );
    let shared = targets[1];
    targets[1].server = narrow;
    targets[1].server_length = narrow_length;
    assert_eq!(
        step(&targets, 1, &mut result),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        (
            result.kind,
            result.stream,
            result.status,
            result.delivery.present
        ),
        (2, 1, OPENIEC61850_STATUS_RESOURCE_LIMIT, 0)
    );
    assert_eq!(step(&targets, 1, &mut result), 0);
    assert_eq!(
        (result.kind, result.stream, result.delivery.more_segments),
        (1, 0, 0)
    );
    targets[1] = shared;
    assert_eq!(step(&targets, 1, &mut result), 0);
    assert_eq!(
        (result.kind, result.stream, result.delivery.more_segments),
        (1, 1, 0)
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(narrow, narrow_length) },
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_scheduler_deinit(arena, layout.bytes) }),
        0
    );
    for i in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(refs[i]) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_deinit(rcb_regions[i].0, rcb_regions[i].1)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(servers[i].0, servers[i].1) }),
            0
        );
    }
}
