//! Retained DATA/backpressure uses the same original report/control/model owners.
use super::*;
#[test]
fn native_pending_data_routes_mixed_report_process_write_and_saved_reply_without_replay() {
    let mut r = Router::new();
    let e = r.entries();
    r.detach();
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let request = write(
        &[
            name(b"LLN0$RP$r$Resv"),
            name(b"LLN0$RP$r$RptEna"),
            name(b"LLN0$ST$Mod$stVal"),
        ],
        &[
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(false),
        ],
    );
    peer.queue_data::<Infallible>(&request).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, sl, &mut driver, 2);
    driver.blocked = true;
    let reports = r.input(&e);
    let status = no_alloc(|| unsafe {
        openiec61850_arena_server_dispatch_ied_reports(
            server,
            sl,
            r.runtime.model.as_mut_ptr().cast(),
            r.runtime.model_length,
            r.controls.as_mut_ptr().cast(),
            r.controls_length,
            r.work.as_mut_ptr().cast(),
            r.work_length,
            reports,
            policy(),
            1,
        )
    });
    assert!(status == 0 || status == 4);
    for _ in 0..3 {
        poll(server, sl, &mut driver);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_ied_reports(
                server,
                sl,
                r.runtime.model.as_mut_ptr().cast(),
                r.runtime.model_length,
                r.controls.as_mut_ptr().cast(),
                r.controls_length,
                r.work.as_mut_ptr().cast(),
                r.work_length,
                reports,
                policy(),
                1,
            )
        }),
        6
    );
    driver.blocked = false;
    let mut wire = drain_server(server, sl, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("mixed RCB reply")
    };
    assert_eq!(
        decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success; 3]
    );
    let state = r.call(
        &e,
        policy(),
        &read(&[name(b"LLN0$RP$r$RptEna"), name(b"LLN0$ST$Mod$stVal")]),
        4096,
    );
    assert_eq!(
        values(&state),
        vec![
            AccessResult::Success(Data::Boolean(true)),
            AccessResult::Success(Data::Boolean(false))
        ]
    );
    r.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}
