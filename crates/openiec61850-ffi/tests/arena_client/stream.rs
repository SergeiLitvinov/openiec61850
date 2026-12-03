//! Allocation-counted external polling destination and copied-chunk admission.
use super::*;
use openiec61850_mms::file_service::*;
fn config() -> OpenIec61850ArenaDownloadConfig {
    OpenIec61850ArenaDownloadConfig {
        maximum_bytes: 1_048_576,
        maximum_chunks: 3,
        maximum_chunk_bytes: 2,
    }
}
fn response(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    value: BorrowedFileResponse<'_>,
) {
    let mut scratch = [0; 128];
    let n = encode_file_response_into(id, value, FileLimits::default(), &mut scratch).unwrap();
    peer.queue_data::<Infallible>(&scratch[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
}
#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture validates external destination pressure, exact EOF, discard/repair, commit and cleanup."
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let parts = [b"f".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    let record = OpenIec61850ArenaIdentifier {
        bytes: parts[0].as_ptr(),
        length: 1,
    };
    let mut progress = OpenIec61850ArenaDownloadProgress::default();
    let client = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut layout = OpenIec61850ArenaClientLayout::default();
    let mut buffered = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_stream_layout(client, config(), &raw mut layout)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_layout(client, config(), &raw mut buffered)
        }),
        0
    );
    assert_eq!(buffered.bytes - layout.bytes, config().maximum_bytes);
    assert!(layout.bytes <= len); // No storage proportional to maximum file size.
    for size in [0, 3] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_stream_begin(
                    arena,
                    len,
                    1,
                    50,
                    config(),
                    &raw const record,
                    1,
                )
            }),
            0
        );
        let id = 8100 + size * 10;
        download_queue(
            arena,
            len,
            backend,
            peer,
            id,
            BorrowedFileRequest::Open { name, position: 0 },
        );
        download_reply(
            arena,
            len,
            backend,
            peer,
            id,
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: 0,
                attributes: FileAttributes {
                    size,
                    last_modified: None,
                },
            }),
            0,
            &mut progress,
        );
        assert_eq!(progress.streaming, 1);
        let chunks: &[&[u8]] = if size == 0 { &[b""] } else { &[b"ab", b"c"] };
        let mut offset = 0;
        for (index, bytes) in chunks.iter().enumerate() {
            let read_id = id + 1 + u32::try_from(index).unwrap();
            download_queue(
                arena,
                len,
                backend,
                peer,
                read_id,
                BorrowedFileRequest::Read(0),
            );
            let read = BorrowedFileResponse::Read(FileReadResponse {
                data: bytes,
                more_follows: index + 1 < chunks.len(),
            });
            response(arena, len, backend, peer, read_id, read);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_accept(arena, len, 1, &raw mut progress)
                }),
                6
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_stream_commit(
                        arena,
                        len,
                        1,
                        &raw mut progress,
                    )
                }),
                6
            );
            let mut chunk = OpenIec61850ArenaDownloadChunk::default();
            let mut output = [0xcc; 2];
            if !bytes.is_empty() {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_stream_read(
                            arena,
                            len,
                            1,
                            output.as_mut_ptr(),
                            bytes.len() - 1,
                            &raw mut chunk,
                        )
                    }),
                    5
                );
                assert_eq!(output, [0xcc; 2]);
                assert_eq!(chunk.length, bytes.len());
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_stream_commit(
                            arena,
                            len,
                            1,
                            &raw mut progress,
                        )
                    }),
                    6
                );
            }
            for _ in 0..2 {
                let pointer = if bytes.is_empty() {
                    core::ptr::null_mut()
                } else {
                    output.as_mut_ptr()
                };
                let capacity = if bytes.is_empty() { 0 } else { 2 };
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_stream_read(
                            arena,
                            len,
                            1,
                            pointer,
                            capacity,
                            &raw mut chunk,
                        )
                    }),
                    0
                );
                assert_eq!(&output[..bytes.len()], *bytes);
                assert_eq!(
                    (chunk.invoke_id, chunk.offset, chunk.length),
                    (read_id, offset, bytes.len())
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_inspect(arena, len, &raw mut progress)
                }),
                0
            );
            assert_eq!(
                (
                    progress.accepted_bytes,
                    progress.chunk_ready,
                    progress.destination_started
                ),
                (offset, 1, 1)
            );
            let calls = backend.calls;
            assert_eq!(poll(arena, len, backend).kind, 2);
            assert_eq!(backend.calls, calls);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_next(
                        arena,
                        len,
                        1,
                        read_id + 100,
                        &raw mut progress,
                    )
                }),
                6
            );
            if size == 3 && index == 0 {
                assert_eq!(
                    no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                    0
                );
                response(arena, len, backend, peer, read_id, read);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_stream_commit(
                            arena,
                            len,
                            1,
                            &raw mut progress,
                        )
                    }),
                    6
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_stream_read(
                            arena,
                            len,
                            1,
                            output.as_mut_ptr(),
                            2,
                            &raw mut chunk,
                        )
                    }),
                    0
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_stream_commit(
                        arena,
                        len,
                        1,
                        &raw mut progress,
                    )
                }),
                0
            );
            offset += bytes.len();
            assert_eq!((progress.accepted_bytes, progress.chunk_ready), (offset, 0));
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_stream_commit(
                        arena,
                        len,
                        1,
                        &raw mut progress,
                    )
                }),
                6
            );
        }
        assert_eq!(progress.phase, 3); // EOF alone never completes the transfer.
        download_queue(
            arena,
            len,
            backend,
            peer,
            id + 4,
            BorrowedFileRequest::Close(0),
        );
        download_reply(
            arena,
            len,
            backend,
            peer,
            id + 4,
            BorrowedFileResponse::Closed,
            0,
            &mut progress,
        );
        assert_eq!(
            (progress.phase, progress.has_handle, progress.streaming),
            (4, 0, 1)
        );
        let mut result = OpenIec61850ArenaDownloadResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_take(
                    arena,
                    len,
                    core::ptr::null_mut(),
                    0,
                    &raw mut result,
                )
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_end(arena, len, 0, &raw mut progress)
            }),
            0
        );
    }
    // Failed application consumption cancels the local Read but preserves the known handle.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_stream_begin(
                arena,
                len,
                1,
                50,
                config(),
                &raw const record,
                1,
            )
        }),
        0
    );
    download_queue(
        arena,
        len,
        backend,
        peer,
        8200,
        BorrowedFileRequest::Open { name, position: 0 },
    );
    download_reply(
        arena,
        len,
        backend,
        peer,
        8200,
        BorrowedFileResponse::Open(FileOpenResponse {
            frsm_id: 0,
            attributes: FileAttributes {
                size: 2,
                last_modified: None,
            },
        }),
        0,
        &mut progress,
    );
    download_queue(
        arena,
        len,
        backend,
        peer,
        8201,
        BorrowedFileRequest::Read(0),
    );
    response(
        arena,
        len,
        backend,
        peer,
        8201,
        BorrowedFileResponse::Read(FileReadResponse {
            data: b"ab",
            more_follows: false,
        }),
    );
    let mut bytes = [0; 2];
    let mut chunk = OpenIec61850ArenaDownloadChunk::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_stream_read(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                2,
                &raw mut chunk,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_cancel(arena, len, &raw mut progress)
        }),
        0
    );
    assert_eq!(
        (
            progress.accepted_bytes,
            progress.destination_started,
            progress.has_handle,
            progress.chunk_ready
        ),
        (0, 1, 1, 0)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_cleanup(arena, len, 1, 60, &raw mut progress)
        }),
        0
    );
    // Shared queue helper checks deadline 50, so queue cleanup directly here.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_next(arena, len, 1, 8202, &raw mut progress)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    download_reply(
        arena,
        len,
        backend,
        peer,
        8202,
        BorrowedFileResponse::Closed,
        0,
        &mut progress,
    );
    assert_eq!((progress.phase, progress.destination_started), (7, 1));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_end(arena, len, 0, &raw mut progress)
        }),
        0
    );
}
