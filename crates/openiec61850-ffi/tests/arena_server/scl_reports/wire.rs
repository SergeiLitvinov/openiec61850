//! Copied source RCBs serve actual MMS after engineering source destruction.
use super::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep source destruction, wire reads and teardown in one lifetime"
)]
fn installed_reports_serve_original_scalars_and_keep_source_receipt_after_runtime_control() {
    let xml = report_source(false);
    let source = graph(&xml);
    let plan = plan(source);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut reports = [ReportRuntime::new(plan, 0), ReportRuntime::new(plan, 1)];
    for (index, report) in reports.iter_mut().enumerate() {
        assert_eq!(report.init(&mut runtime, plan, index, 1), 0);
    }
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(source);
    }
    for (index, report) in reports.iter_mut().enumerate() {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        let (fc, name, revision, buffer, period) = if index == 0 {
            ("RP", "r", 11, 17, 100)
        } else {
            ("BR", "b", 12, 19, 200)
        };
        let names = [
            format!("LLN0${fc}${name}$ConfRev"),
            format!("LLN0${fc}${name}$BufTm"),
            format!("LLN0${fc}${name}$IntgPd"),
        ];
        let variables = names.each_ref().map(|item| ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: item.as_bytes(),
        });
        let mut encoded = [0; 1024];
        let used = encode_read_request_into(
            91,
            BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &variables,
                )),
            },
            &mut encoded,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&encoded[..used]).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, sl, &mut driver, 2);
        let owner = OpenIec61850ArenaServerRcbAssociation {
            id: 7,
            generation: 1,
        };
        let policy = OpenIec61850ArenaServerRcbPolicy {
            association: owner,
            permissions: 1,
            has_error: 0,
            error_class: 0,
            error_value: 0,
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_rcb(
                    server,
                    sl,
                    1,
                    report.rcb.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    policy,
                )
            }),
            0
        );
        let mut wire = drain_server(server, sl, &mut driver);
        let BorrowedMmsEvent::Data(data) = event(&mut peer, &mut wire) else {
            panic!("source RCB response")
        };
        assert_eq!(
            decode_read_response(data).unwrap().1.results,
            vec![
                AccessResult::Success(Data::Unsigned(revision)),
                AccessResult::Success(Data::Unsigned(buffer)),
                AccessResult::Success(Data::Unsigned(period))
            ]
        );
        let commands = [
            OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 },
            OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    report.rcb.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    owner,
                    1,
                    commands.as_ptr(),
                    commands.len(),
                )
            }),
            0
        );
        assert_eq!(report.check(&mut runtime, ptr::null()), 0);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
    }
    for report in &mut reports {
        report.clear();
    }
    runtime.clear();
}
