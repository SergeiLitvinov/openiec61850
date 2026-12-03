use super::*;
use openiec61850_mms::file_service::*;

#[derive(Default)]
struct Sink {
    calls: usize,
    bytes: [u8; 3],
    refuse: bool,
}

unsafe extern "C" fn publish(context: *mut c_void, data: *const u8, length: usize) -> i32 {
    let sink = unsafe { &mut *context.cast::<Sink>() };
    sink.calls += 1;
    if sink.refuse || length != sink.bytes.len() {
        return 1;
    }
    sink.bytes
        .copy_from_slice(unsafe { core::slice::from_raw_parts(data, length) });
    0
}

unsafe extern "C" fn end_of_stream(_: *mut c_void, _: *mut u8, _: usize) -> isize {
    0
}

#[test]
fn arena_obtain_file_refuses_unfit_reverse_open_before_initializing_workspace() {
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client_with_receive_detail(&mut storage, &mut upper, true, 100, 512, Some(64));
    connect_server(arena, length, &mut driver, &mut peer, true);
    peer.queue_file_request::<Infallible>(
        7,
        50,
        BorrowedFileRequest::Obtain {
            source: BorrowedFileName::from_component(&[b'x'; 80]),
            destination: BorrowedFileName::from_component(b"target"),
        },
        FileLimits::default(),
    )
    .unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(arena, length, &mut driver, 2);
    let mut workspace = [0xa5_u8; 160];
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_obtain_file_begin(
                    arena,
                    length,
                    1,
                    2,
                    workspace.as_mut_ptr(),
                    workspace.len(),
                    2,
                )
            }),
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        );
        assert_eq!(workspace, [0xa5; 160]);
    }
    unsafe { openiec61850_arena_server_deinit(arena, length) };
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Verify complete fragmented C ABI transfer lifecycles"
)]
fn arena_obtain_file_no_alloc_publish_refuse_expire_cancel_and_disconnect() {
    let mut workspace = [core::mem::MaybeUninit::<u8>::uninit(); 96];
    'association: for (refuse_first, expired, cancelled, disconnect) in [
        (false, false, false, true),
        (false, false, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
    ] {
        let (mut memory, length) = arena();
        let arena = memory.as_mut_ptr().cast();
        let mut driver = driver();
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut storage, &mut upper, true);
        connect_server(arena, length, &mut driver, &mut peer, true);
        let source_parts = [b"folder".as_slice(), b"source".as_slice()];
        let destination_parts = [b"destination".as_slice()];
        let source = BorrowedFileName::from_slice(&source_parts);
        let destination = BorrowedFileName::from_slice(&destination_parts);
        let limits = FileLimits::default();
        for attempt in 0..=usize::from(refuse_first) {
            let refuse = refuse_first && attempt == 0;
            let payload = if attempt == 0 { b"abc" } else { b"xyz" };
            peer.queue_file_request::<Infallible>(
                7,
                50,
                BorrowedFileRequest::Obtain {
                    source,
                    destination,
                },
                limits,
            )
            .unwrap();
            driver.backend.rx = drain(&mut peer, 1);
            until(arena, length, &mut driver, 2);
            let start = |size| {
                no_alloc(|| unsafe {
                    openiec61850_arena_server_obtain_file_begin(
                        arena,
                        length,
                        1,
                        2,
                        workspace.as_mut_ptr().cast(),
                        size,
                        2,
                    )
                })
            };
            let mut start = start;
            assert_eq!(start(1), OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
            assert_eq!(start(96), 0);
            let mut sink = Sink {
                refuse,
                ..Sink::default()
            };
            let mut obtained = 99;
            let mut finish = |now| {
                no_alloc(|| unsafe {
                    openiec61850_arena_server_obtain_file_finish(
                        arena,
                        length,
                        now,
                        Some(publish),
                        ptr::from_mut(&mut sink).cast(),
                        &raw mut obtained,
                    )
                })
            };
            assert_eq!(finish(1), OPENIEC61850_STATUS_INVALID_STATE);
            for (id, request, reply) in [
                (
                    7,
                    BorrowedFileRequest::Open {
                        name: source,
                        position: 0,
                    },
                    BorrowedFileResponse::Open(FileOpenResponse {
                        frsm_id: -7,
                        attributes: FileAttributes {
                            size: 3,
                            last_modified: None,
                        },
                    }),
                ),
                (
                    8,
                    BorrowedFileRequest::Read(-7),
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: &payload[..2],
                        more_follows: true,
                    }),
                ),
                (
                    9,
                    BorrowedFileRequest::Read(-7),
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: &payload[2..],
                        more_follows: false,
                    }),
                ),
                (
                    10,
                    BorrowedFileRequest::Close(-7),
                    BorrowedFileResponse::Closed,
                ),
            ] {
                if cancelled && id == 9 {
                    continue;
                }
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_obtain_file_queue(arena, length, 1, id)
                    }),
                    0
                );
                let BorrowedMmsEvent::Data(bytes) =
                    event(&mut peer, &mut drain_server(arena, length, &mut driver))
                else {
                    panic!("reverse request")
                };
                assert_eq!(
                    decode_file_request_borrowed(bytes, limits),
                    Ok((id, request))
                );
                if disconnect && id == 9 {
                    let mut event = OpenIec61850ArenaServerEvent::default();
                    let io = OpenIec61850ArenaServerIo {
                        context: ptr::from_mut(&mut driver).cast(),
                        receive: Some(end_of_stream),
                        transmit: Some(send),
                    };
                    let status = no_alloc(|| unsafe {
                        openiec61850_arena_server_poll(arena, length, io, 1, 0, &raw mut event)
                    });
                    assert_eq!(status, OPENIEC61850_STATUS_OPERATION_FAILED);
                    assert_eq!(event.eof, 1);
                    assert_eq!(finish(1), status);
                    assert_eq!(obtained, 99);
                    assert_eq!(sink.calls, 0);
                    assert_eq!(driver.backend.tx, [] as [u8; 0]);
                    assert_eq!(
                        no_alloc(|| unsafe { openiec61850_arena_server_deinit(arena, length) }),
                        0
                    );
                    continue 'association;
                }
                if !disconnect && !refuse && !expired && !cancelled && id == 8 {
                    peer.queue_identify::<Infallible>(id, 50).unwrap();
                    driver.backend.rx = drain(&mut peer, 1);
                    until(arena, length, &mut driver, 2);
                    let mut handler = Handler::default();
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
                    assert!(matches!(
                        event(&mut peer, &mut drain_server(arena, length, &mut driver)),
                        BorrowedMmsEvent::Data(_)
                    ));
                    let (reply_id, reply) = peer
                        .accept_received_identify_response::<Infallible>(1)
                        .unwrap();
                    assert_eq!(reply_id, id);
                    assert_eq!(reply.vendor_name, b"v");
                }
                if cancelled && id == 8 {
                    let mut scratch = [0; 16];
                    let used = encode_cancel_request_into(7, &mut scratch).unwrap();
                    peer.queue_data::<Infallible>(&scratch[..used]).unwrap();
                    driver.backend.rx = drain(&mut peer, 1);
                    until(arena, length, &mut driver, 2);
                    assert_eq!(
                        no_alloc(|| unsafe {
                            openiec61850_arena_server_obtain_file_accept(arena, length, 1, 1)
                        }),
                        0
                    );
                    let BorrowedMmsEvent::Data(bytes) =
                        event(&mut peer, &mut drain_server(arena, length, &mut driver))
                    else {
                        panic!("Cancel acknowledgement")
                    };
                    assert_eq!(decode_cancel_response(bytes), Ok(7));
                }
                peer.queue_file_response::<Infallible>(id, reply, limits)
                    .unwrap();
                driver.backend.rx = drain(&mut peer, 1);
                until(arena, length, &mut driver, 2);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_obtain_file_accept(arena, length, 1, 0)
                    }),
                    0
                );
            }
            let now = if expired { 2 } else { 1 };
            assert_eq!(finish(now), 0);
            assert_eq!(finish(now), OPENIEC61850_STATUS_INVALID_STATE);
            let success = !refuse && !expired && !cancelled;
            assert_eq!(obtained, u32::from(success));
            assert_eq!(sink.calls, usize::from(!expired && !cancelled));
            assert_eq!(sink.bytes, if success { *payload } else { [0; 3] });
            if cancelled {
                assert_eq!(poll(arena, length, &mut driver).transmit_idle, 1);
                assert_eq!(driver.backend.tx, [] as [u8; 0]);
            } else {
                let BorrowedMmsEvent::Data(bytes) = event(
                    &mut peer,
                    &mut drain_server_at(arena, length, &mut driver, now),
                ) else {
                    panic!("final reply")
                };
                if success {
                    assert_eq!(
                        decode_file_response_borrowed(bytes, limits),
                        Ok((7, BorrowedFileResponse::Obtained))
                    );
                } else {
                    assert_eq!(decode_confirmed_error(bytes).unwrap().invoke_id, 7);
                    assert!(no_alloc(|| peer
                        .accept_received_negative_response::<Infallible>(now)
                        .is_ok()));
                }
            }
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(arena, length) }),
            0
        );
    }
}
