//! Original runner queue admission/backpressure and target lineage.
use super::*;
use openiec61850_mms::variable_access::information_report::InformationReportLimits;

#[test]
fn scheduled_failure_survives_busy_output_through_c_abi() {
    let (mut runtime, mut endpoint) = fixture(3);
    let mut actuator = Actuator { calls: 0, cause: 7 };
    let p = policy(&mut actuator);
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    assert_eq!(
        endpoint
            .handle(&mut runtime, p, 1, &request(3, b"Oper", 10, true))
            .0,
        0
    );
    assert_eq!(
        endpoint
            .handle(&mut runtime, p, 2, &request(3, b"Oper", 11, true))
            .0,
        6
    );
    let a = endpoint.pointer();
    let length = endpoint.length;
    let model = runtime.model.as_mut_ptr().cast();
    let poll = |now| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_poll(a, length, model, runtime.model_length, p, now)
        })
    };
    assert_eq!(poll(50), 6);
    assert_eq!(actuator.calls, 1);
    let state = endpoint.state();
    assert_eq!(state.has_wake, 0);
    assert!(state.information_bytes > 0);

    for (number, cause, count) in [(11, 12, 1), (10, 7, 2)] {
        let mut queued = 0;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_queue_information(
                    a,
                    length,
                    server,
                    sl,
                    association(),
                    &raw mut queued,
                )
            }),
            0
        );
        assert_eq!(queued, 1);
        let mut wire = drain_server(server, sl, &mut driver);
        let BorrowedMmsEvent::Data(data) = event(&mut peer, &mut wire) else {
            panic!("control information");
        };
        let report = openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(
            data, InformationReportLimits::default(),
        ).unwrap();
        assert_eq!(report.results.iter().count(), count);
        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) =
            report.results.iter().next()
        else {
            panic!("LastApplError");
        };
        assert_eq!(fields.iter().nth(3), Some(BorrowedData::Unsigned(number)));
        assert_eq!(fields.iter().last(), Some(BorrowedData::Integer(cause)));
        if number == 11 {
            let state = endpoint.state();
            assert_eq!(
                (state.has_wake, state.wake_at, state.information_bytes),
                (1, 0, 0)
            );
            assert_eq!(poll(50), 0);
        }
    }
    let state = endpoint.state();
    assert_eq!((state.has_wake, state.information_bytes), (0, 0));
    assert_eq!(actuator.calls, 1);
    endpoint.clear();
    runtime.clear();
}

#[test]
fn selection_expiry_and_disconnect_retire_exact_generation_without_actuation() {
    let (mut runtime, mut endpoint) = fixture(2);
    let mut actuator = Actuator::default();
    let p = policy(&mut actuator);
    assert_eq!(
        endpoint
            .handle(&mut runtime, p, 1, &request(2, b"SBO", 1, false))
            .0,
        0
    );
    assert_eq!(endpoint.state().kind, 1);
    let a = endpoint.pointer();
    let model = runtime.model.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_poll(
                a,
                endpoint.length,
                model,
                runtime.model_length,
                p,
                101,
            )
        }),
        0
    );
    assert_eq!(endpoint.state().kind, 0);
    assert_eq!(actuator.calls, 0);
    endpoint.clear();
    runtime.clear();
    let (mut runtime, mut endpoint) = fixture(3);
    let a = endpoint.pointer();
    assert_eq!(
        endpoint
            .handle(&mut runtime, p, 1, &request(3, b"Oper", 2, true))
            .0,
        0
    );
    assert_eq!(endpoint.state().kind, 2);
    let foreign = OpenIec61850ArenaServerRcbAssociation {
        generation: 4,
        ..association()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_disconnect(a, endpoint.length, foreign)
        }),
        0
    );
    assert_eq!(endpoint.state().kind, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_disconnect(a, endpoint.length, association())
        }),
        0
    );
    assert_eq!(endpoint.state().kind, 0);
    assert_eq!(actuator.calls, 0);
    endpoint.clear();
    runtime.clear();
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One original runner proves saturation, preserved output, drain/retry and stale target refusal"
)]
fn retained_information_retries_actual_server_queue_without_reexecuting_actuator() {
    let (mut runtime, mut endpoint) = fixture(3);
    let mut actuator = Actuator::default();
    let p = policy(&mut actuator);
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let a = endpoint.pointer();
    let model = runtime.model.as_mut_ptr().cast();
    let mut queued = 99;
    let mut admitted = 0;
    let mut blocked = false;
    for number in 1..=64 {
        assert_eq!(
            endpoint
                .handle(
                    &mut runtime,
                    p,
                    u64::from(number),
                    &request(3, b"Oper", number, false)
                )
                .0,
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_complete(
                    a,
                    endpoint.length,
                    model,
                    runtime.model_length,
                    association(),
                    u32::from(number),
                    1,
                    0,
                )
            }),
            0
        );
        let result = no_alloc(|| unsafe {
            openiec61850_arena_server_control_queue_information(
                a,
                endpoint.length,
                server,
                sl,
                association(),
                &raw mut queued,
            )
        });
        if result == 0 {
            assert_eq!(result, 0);
            assert_eq!(queued, 1);
            assert_eq!(endpoint.state().information_bytes, 0);
            admitted += 1;
        } else {
            assert_eq!(result, 6);
            assert_eq!(queued, 1);
            assert!(endpoint.state().information_bytes > 0);
            blocked = true;
            break;
        }
    }
    assert!(blocked && admitted > 0);
    let calls = actuator.calls;
    assert_eq!(calls, admitted + 1);
    let wire = drain_server(server, sl, &mut driver);
    let mut offset = 0;
    for _ in 0..admitted {
        let size = usize::from(u16::from_be_bytes([
            wire.bytes[offset + 2],
            wire.bytes[offset + 3],
        ]));
        let mut frame = Wire {
            bytes: wire.bytes[offset..offset + size].to_vec(),
            chunk: 1,
            ..Default::default()
        };
        offset += size;
        let BorrowedMmsEvent::Data(data) = event(&mut peer, &mut frame) else {
            panic!("control information")
        };
        assert!(
        openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(
            data,
            InformationReportLimits::default()
        )
        .is_ok()
    );
    }
    assert_eq!(offset, wire.bytes.len());
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_queue_information(
                a,
                endpoint.length,
                server,
                sl,
                association(),
                &raw mut queued,
            )
        }),
        0
    );
    assert_eq!(queued, 1);
    assert_eq!(endpoint.state().information_bytes, 0);
    assert_eq!(actuator.calls, calls);
    let mut wire = drain_server(server, sl, &mut driver);
    assert!(matches!(
        event(&mut peer, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_queue_information(
                a,
                endpoint.length,
                server,
                sl,
                association(),
                &raw mut queued,
            )
        }),
        0
    );
    assert_eq!(queued, 0);
    publish_new_model(&mut runtime, server, sl);
    assert_eq!(
        endpoint
            .handle(&mut runtime, p, 100, &request(3, b"Oper", 100, false))
            .0,
        6
    );
    assert_eq!(actuator.calls, calls);
    endpoint.clear();
    runtime.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}
#[test]
fn short_references_roll_back_and_missing_actuator_refuses_before_admission() {
    let graph = graph(&source(1));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut control = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_control(plan, 0, &raw mut control) },
        0
    );
    let mut endpoint = Endpoint::new();
    let short = OpenIec61850ArenaServerControlConfig {
        maximum_reference_bytes: 1,
        ..config()
    };
    assert_eq!(endpoint.init(&mut runtime, control, short), 4);
    assert!(
        endpoint.memory[0].to_ne_bytes()[..8]
            .iter()
            .all(|b| *b == 0)
    );
    assert_eq!(endpoint.init(&mut runtime, control, config()), 0);
    let mut actuator = Actuator::default();
    let p = policy(&mut actuator);
    let p = OpenIec61850ArenaServerControlPolicy { operate: None, ..p };
    let refused = endpoint.handle(&mut runtime, p, 1, &request(1, b"Oper", 1, false));
    assert_eq!((refused.0, refused.1, refused.2), (1, 999, 999));
    assert_eq!(endpoint.state().kind, 0);
    endpoint.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_control_plan_destroy(control);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
