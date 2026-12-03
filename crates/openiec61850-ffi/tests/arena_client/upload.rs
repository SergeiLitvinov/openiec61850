//! Allocation-counted original-session ObtainFile and reverse namespace/pressure fixtures.
use super::*;
use openiec61850_mms::{
    file_service::*,
    services::{LogicalStatus, PhysicalStatus, StatusResponse, encode_status_response_into},
};
pub(super) fn config() -> OpenIec61850ArenaUploadConfig {
    OpenIec61850ArenaUploadConfig {
        maximum_bytes: 3,
        maximum_chunks: 3,
        maximum_chunk_bytes: 2,
        source_handle: -7,
    }
}
pub(super) fn receive_request(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    request: BorrowedFileRequest<'_>,
) {
    let mut data = [0; 256];
    let length = encode_file_request_into(id, request, FileLimits::default(), &mut data).unwrap();
    peer.queue_data::<Infallible>(&data[..length]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
}
fn serve(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    expected: BorrowedFileResponse<'_>,
) {
    let mut progress = OpenIec61850ArenaUploadProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_upload_serve(arena, len, 1, 2, &raw mut progress)
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    assert_eq!(
        decode_file_response_borrowed(data, FileLimits::default()).unwrap(),
        (id, expected)
    );
    assert_eq!(progress.has_pending, 1);
}
pub(super) fn start(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
) {
    let mut progress = OpenIec61850ArenaUploadProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_upload_start(arena, len, 1, id, &raw mut progress)
        }),
        0
    );
    assert_eq!(
        (
            progress.invoke_id,
            progress.has_pending,
            progress.destination_uncertain
        ),
        (id, 1, 1)
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    let source = [b"a".as_slice(), b"b".as_slice()];
    let dest = [b"out".as_slice()];
    assert_eq!(
        decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
        (
            id,
            BorrowedFileRequest::Obtain {
                source: BorrowedFileName::from_slice(&source),
                destination: BorrowedFileName::from_slice(&dest),
            }
        )
    );
}
pub(super) fn acknowledgement(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    result: i32,
) {
    let mut response = [0; 128];
    let length = encode_file_response_into(
        id,
        BorrowedFileResponse::Obtained,
        FileLimits::default(),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..length]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut progress = OpenIec61850ArenaUploadProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_upload_accept(arena, len, 1, &raw mut progress)
        }),
        result
    );
}
fn begin(arena: *mut core::ffi::c_void, len: usize, bytes: &[u8]) {
    begin_with_config(arena, len, bytes, config());
}

pub(super) fn begin_with_config(
    arena: *mut core::ffi::c_void,
    len: usize,
    bytes: &[u8],
    config: OpenIec61850ArenaUploadConfig,
) {
    let parts = [
        OpenIec61850ArenaIdentifier {
            bytes: b"a".as_ptr(),
            length: 1,
        },
        OpenIec61850ArenaIdentifier {
            bytes: b"b".as_ptr(),
            length: 1,
        },
    ];
    let dest = [OpenIec61850ArenaIdentifier {
        bytes: b"out".as_ptr(),
        length: 3,
    }];
    let query = OpenIec61850ArenaUploadQuery {
        source: parts.as_ptr(),
        source_count: 2,
        destination: dest.as_ptr(),
        destination_count: 1,
        bytes: bytes.as_ptr(),
        length: bytes.len(),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_upload_begin(arena, len, 1, 50, config, query)
        }),
        0
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "Whole C upload checks empty/copy/early ACK/same-number IDs/queue pressure/saved RX and final publication"
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let source_parts = [b"a".as_slice(), b"b".as_slice()];
    let name = BorrowedFileName::from_slice(&source_parts);
    let mut progress = OpenIec61850ArenaUploadProgress::default();
    for size in [0, 3] {
        let id = 7800 + size * 10;
        let mut source_bytes = *b"abc";
        begin(arena, len, &source_bytes[..usize::try_from(size).unwrap()]);
        source_bytes.fill(b'x');
        start(arena, len, backend, peer, id);
        acknowledgement(arena, len, backend, peer, id, 8); // Early success cannot retire original ID.
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_upload_inspect(arena, len, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (progress.phase, progress.has_pending, progress.invoke_id),
            (1, 1, id)
        );
        receive_request(
            arena,
            len,
            backend,
            peer,
            id,
            BorrowedFileRequest::Open { name, position: 0 },
        );
        serve(
            arena,
            len,
            backend,
            peer,
            id,
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: -7,
                attributes: FileAttributes {
                    size,
                    last_modified: None,
                },
            }),
        );
        receive_request(arena, len, backend, peer, id, BorrowedFileRequest::Read(-7));
        if size == 0 {
            serve(
                arena,
                len,
                backend,
                peer,
                id,
                BorrowedFileResponse::Read(FileReadResponse {
                    data: &[],
                    more_follows: false,
                }),
            );
        } else {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_status(arena, len, 7900, 50, 0) }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_upload_serve(arena, len, 1, 2, &raw mut progress)
                }),
                6
            );
            assert_eq!(
                (
                    progress.has_saved_reverse,
                    progress.saved_reverse_id,
                    progress.supplied_bytes,
                    progress.chunks
                ),
                (1, id, 0, 0)
            );
            let mut response = [0; 128];
            let length = encode_status_response_into(
                7900,
                StatusResponse {
                    logical: LogicalStatus::StateChangesAllowed,
                    physical: PhysicalStatus::Operational,
                    local_detail: None,
                },
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..length]).unwrap();
            backend.rx = drain(peer, 1);
            let initial_offset = backend.rx.offset;
            let mut status_request = drain_client(arena, len, backend);
            assert_eq!(backend.rx.offset, initial_offset); // Saved reverse pressure drains TX without reading peer DATA.
            assert!(matches!(
                event(peer, &mut status_request),
                BorrowedMmsEvent::Data(_)
            ));
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_upload_serve(arena, len, 1, 1, &raw mut progress)
                }),
                0
            );
            assert_eq!(
                (
                    progress.has_saved_reverse,
                    progress.supplied_bytes,
                    progress.chunks
                ),
                (0, 1, 1)
            );
            accept_peer(arena, len, backend, 2);
            let mut status = OpenIec61850ArenaStatus::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_status(
                        arena,
                        len,
                        1,
                        core::ptr::null_mut(),
                        0,
                        &raw mut status,
                    )
                }),
                0
            );
            assert_eq!(status.invoke_id, 7900);
            let mut wire = drain_client(arena, len, backend);
            let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
                panic!();
            };
            assert_eq!(
                decode_file_response_borrowed(data, FileLimits::default()).unwrap(),
                (
                    id,
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: b"a",
                        more_follows: true
                    })
                )
            );
            receive_request(
                arena,
                len,
                backend,
                peer,
                id + 1,
                BorrowedFileRequest::Read(-7),
            );
            serve(
                arena,
                len,
                backend,
                peer,
                id + 1,
                BorrowedFileResponse::Read(FileReadResponse {
                    data: b"bc",
                    more_follows: false,
                }),
            );
        }
        acknowledgement(arena, len, backend, peer, id, 8); // EOF still requires reverse Close.
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
            0
        );
        receive_request(
            arena,
            len,
            backend,
            peer,
            id + 2,
            BorrowedFileRequest::Close(-7),
        );
        serve(
            arena,
            len,
            backend,
            peer,
            id + 2,
            BorrowedFileResponse::Closed,
        );
        acknowledgement(arena, len, backend, peer, id, 0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_upload_inspect(arena, len, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (
                progress.phase,
                progress.has_pending,
                progress.source_opened,
                progress.source_close_queued,
                progress.destination_uncertain,
                progress.supplied_bytes,
                progress.deadline_ms
            ),
            (5, 0, 1, 1, 0, usize::try_from(size).unwrap(), 50)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_upload_end(arena, len, 0, &raw mut progress)
            }),
            0
        );
    }
    recovery(arena, len, backend, peer);
}
#[allow(
    clippy::too_many_lines,
    reason = "C upload failures distinguish exact-name refusal, negative/cancel after source Close and destination uncertainty"
)]
fn recovery(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let parts = [b"a".as_slice(), b"b".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    let mut progress = OpenIec61850ArenaUploadProgress::default();
    for case in 0..4 {
        let id = 7950 + case * 10;
        let bytes: &[u8] = if case == 3 { b"abc" } else { &[] };
        begin(arena, len, bytes);
        start(arena, len, backend, peer, id);
        if case == 0 {
            let concatenated = [b"ab".as_slice()];
            receive_request(
                arena,
                len,
                backend,
                peer,
                id,
                BorrowedFileRequest::Open {
                    name: BorrowedFileName::from_slice(&concatenated),
                    position: 0,
                },
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_upload_serve(arena, len, 1, 2, &raw mut progress)
                }),
                8
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        } else {
            receive_request(
                arena,
                len,
                backend,
                peer,
                id,
                BorrowedFileRequest::Open { name, position: 0 },
            );
            serve(
                arena,
                len,
                backend,
                peer,
                id,
                BorrowedFileResponse::Open(FileOpenResponse {
                    frsm_id: -7,
                    attributes: FileAttributes {
                        size: u32::try_from(bytes.len()).unwrap(),
                        last_modified: None,
                    },
                }),
            );
            receive_request(arena, len, backend, peer, id, BorrowedFileRequest::Read(-7));
            serve(
                arena,
                len,
                backend,
                peer,
                id,
                BorrowedFileResponse::Read(FileReadResponse {
                    data: &bytes[..bytes.len().min(2)],
                    more_follows: case == 3,
                }),
            );
            receive_request(
                arena,
                len,
                backend,
                peer,
                id,
                BorrowedFileRequest::Close(-7),
            );
            serve(arena, len, backend, peer, id, BorrowedFileResponse::Closed);
            if case == 3 {
                acknowledgement(arena, len, backend, peer, id, 8);
                assert_eq!(
                    no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                    0
                );
            }
            if case == 1 {
                let mut response = [0; 128];
                let length = encode_confirmed_error_into(
                    ConfirmedErrorPdu {
                        invoke_id: id,
                        modifier_position: None,
                        service_error: ServiceError {
                            error_class: ErrorClass {
                                class: 11,
                                value: 5,
                            },
                            additional_code: None,
                            additional_description: None,
                            service_specific_information: None,
                        },
                    },
                    ErrorPduLimits::default(),
                    &mut response,
                )
                .unwrap();
                peer.queue_data::<Infallible>(&response[..length]).unwrap();
                backend.rx = drain(peer, 1);
                accept_peer(arena, len, backend, 2);
                let mut negative = OpenIec61850ArenaNegative::default();
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_negative(arena, len, 1, &raw mut negative)
                    }),
                    0
                );
                assert_eq!(negative.invoke_id, id);
            }
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_upload_cancel(arena, len, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (
                progress.phase,
                progress.has_pending,
                progress.destination_possible,
                progress.destination_uncertain
            ),
            (6, 0, 1, 1)
        );
        assert_eq!(progress.source_close_queued, u32::from(case != 0));
        assert_eq!(progress.supplied_bytes, if case == 3 { 2 } else { 0 });
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_upload_end(arena, len, 0, &raw mut progress)
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_upload_end(arena, len, 1, &raw mut progress)
            }),
            0
        );
    }
}
