//! Actual original native DATA dispatch with independent endpoint/model/workspace owners.
use super::*;
#[test]
fn native_connection_uses_common_ied_reply_without_replaying_actuator_when_transport_blocks() {
    let (mut runtime, mut group) = fixture(3);
    let mut scratch = Scratch::new();
    let mut actuator = GroupActuator::default();
    let p = ied_policy(&mut actuator);
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let cmd = request(3, b"Oper", 22, false);
    let mixed = write(
        &[OPER, STATUS],
        &[command_value(&cmd), BorrowedData::Boolean(true)],
    );
    peer.queue_data::<Infallible>(&mixed).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, sl, &mut driver, 2);
    driver.blocked = true;
    let status = no_alloc(|| unsafe {
        openiec61850_arena_server_dispatch_ied(
            server,
            sl,
            runtime.model.as_mut_ptr().cast(),
            runtime.model_length,
            group.pointer(),
            group.length,
            scratch.pointer(),
            scratch.length,
            p,
            1,
        )
    });
    assert!(status == 0 || status == 4);
    assert_eq!(actuator.calls, 1);
    for _ in 0..3 {
        poll(server, sl, &mut driver);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_ied(
                server,
                sl,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                group.pointer(),
                group.length,
                scratch.pointer(),
                scratch.length,
                p,
                1,
            )
        }),
        6
    );
    assert_eq!(actuator.calls, 1);
    driver.blocked = false;
    let mut wire = drain_server(server, sl, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("IED reply")
    };
    assert_eq!(
        decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success; 2]
    );
    assert_boolean(
        &scratch.handle(&mut runtime, &mut group, p, 1, &read(&[STATUS]), 4096),
        true,
    );
    assert_eq!(actuator.calls, 1);
    scratch.clear();
    group.clear();
    runtime.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}
