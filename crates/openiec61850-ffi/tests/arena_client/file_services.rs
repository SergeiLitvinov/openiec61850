use super::*;
pub(super) fn download_config() -> OpenIec61850ArenaDownloadConfig {
    OpenIec61850ArenaDownloadConfig {
        maximum_bytes: 3,
        maximum_chunks: 3,
        maximum_chunk_bytes: 2,
    }
}
pub(super) fn download_queue(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    expected: openiec61850_mms::file_service::BorrowedFileRequest<'_>,
) {
    use openiec61850_mms::file_service::*;
    let mut progress = OpenIec61850ArenaDownloadProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_download_next(arena, len, 1, id, &raw mut progress)
        }),
        0
    );
    assert_eq!(
        (
            progress.has_pending,
            progress.invoke_id,
            progress.deadline_ms
        ),
        (1, id, 50)
    );
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(payload) = event(peer, &mut request) else {
        panic!();
    };
    let (actual, request) = decode_file_request_borrowed(payload, FileLimits::default()).unwrap();
    assert_eq!((actual, request), (id, expected));
}
#[allow(
    clippy::too_many_arguments,
    reason = "Wire fixture preserves explicit owner, ID, response, expected refusal and progress"
)]
pub(super) fn download_reply(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    value: openiec61850_mms::file_service::BorrowedFileResponse<'_>,
    expected: i32,
    progress: &mut OpenIec61850ArenaDownloadProgress,
) {
    use openiec61850_mms::file_service::*;
    let mut response = [0; 256];
    let length =
        encode_file_response_into(id, value, FileLimits::default(), &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..length]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_download_accept(arena, len, 1, progress) }),
        expected
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "Complete C file fixture covers copied name, response repair, hidden staging, exact EOF, Close and capacity retry"
)]
pub(super) fn download_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::file_service::*;
    let original = [b"a.cid".as_slice()];
    let name = BorrowedFileName::from_slice(&original);
    let mut progress = OpenIec61850ArenaDownloadProgress::default();
    let mut result = OpenIec61850ArenaDownloadResult {
        length: 99,
        ..Default::default()
    };
    let mut bytes = [0xa5; 4];
    for size in [0, 3] {
        let mut source = *b"a.cid";
        let parts = [OpenIec61850ArenaIdentifier {
            bytes: source.as_ptr(),
            length: 5,
        }];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_begin(
                    arena,
                    len,
                    1,
                    50,
                    download_config(),
                    parts.as_ptr(),
                    1,
                )
            }),
            0
        );
        source.fill(b'x');
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_take(
                    arena,
                    len,
                    bytes.as_mut_ptr(),
                    4,
                    &raw mut result,
                )
            }),
            6
        );
        assert_eq!(result.length, 99);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_close(arena, len, 0) }),
            6
        );
        let direct = OpenIec61850ArenaFileQuery {
            operation: 3,
            handle: 0,
            position: 0,
            name: core::ptr::null(),
            name_count: 0,
            new_name: core::ptr::null(),
            new_name_count: 0,
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_file_request(arena, len, 7399, 50, direct)
            }),
            6
        );
        let id = 7400 + size * 10;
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
        assert_eq!(
            (
                progress.phase,
                progress.has_handle,
                progress.handle,
                progress.open_uncertain
            ),
            (2, 1, 0, 0)
        );
        let chunks = [(b"ab".as_slice(), true), (b"c".as_slice(), false)];
        let empty = [(&[][..], false)];
        for (index, &(data, more)) in (if size == 0 {
            empty.as_slice()
        } else {
            chunks.as_slice()
        })
        .iter()
        .enumerate()
        {
            let chunk_id = id + 1 + u32::try_from(index).unwrap();
            download_queue(
                arena,
                len,
                backend,
                peer,
                chunk_id,
                BorrowedFileRequest::Read(0),
            );
            if size != 0 && index == 1 {
                for bad in [
                    BorrowedFileResponse::Closed,
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: b"",
                        more_follows: true,
                    }),
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: b"cd",
                        more_follows: false,
                    }),
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: b"",
                        more_follows: false,
                    }),
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: b"c",
                        more_follows: true,
                    }),
                ] {
                    download_reply(arena, len, backend, peer, chunk_id, bad, 8, &mut progress);
                    assert_eq!(
                        no_alloc(|| unsafe {
                            openiec61850_arena_client_download_inspect(
                                arena,
                                len,
                                &raw mut progress,
                            )
                        }),
                        0
                    );
                    assert_eq!(
                        (
                            progress.accepted_bytes,
                            progress.chunks,
                            progress.has_pending,
                            progress.invoke_id
                        ),
                        (2, 2, 1, chunk_id)
                    );
                    assert_eq!(
                        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                        0
                    );
                }
            }
            download_reply(
                arena,
                len,
                backend,
                peer,
                chunk_id,
                BorrowedFileResponse::Read(FileReadResponse {
                    data,
                    more_follows: more,
                }),
                0,
                &mut progress,
            );
        }
        assert_eq!(
            (progress.phase, progress.accepted_bytes),
            (3, usize::try_from(size).unwrap())
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_take(
                    arena,
                    len,
                    bytes.as_mut_ptr(),
                    4,
                    &raw mut result,
                )
            }),
            6
        );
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
            (progress.phase, progress.has_handle, progress.has_pending),
            (4, 0, 0)
        );
        bytes.fill(0xa5);
        if size != 0 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_take(
                        arena,
                        len,
                        bytes.as_mut_ptr(),
                        1,
                        &raw mut result,
                    )
                }),
                5
            );
            assert_eq!(result.length, 3);
            assert!(result.bytes.is_null());
            assert_eq!(bytes, [0xa5; 4]);
        }
        for _ in 0..2 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_take(
                        arena,
                        len,
                        if size == 0 {
                            core::ptr::null_mut()
                        } else {
                            bytes.as_mut_ptr()
                        },
                        if size == 0 { 0 } else { 4 },
                        &raw mut result,
                    )
                }),
                0
            );
            assert_eq!(result.length, usize::try_from(size).unwrap());
            assert_eq!(&bytes[..result.length], &b"abc"[..result.length]);
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_end(arena, len, 0, &raw mut progress)
            }),
            0
        );
        result.length = 99;
    }
    download_recovery_profile(arena, len, backend, peer);
}
#[allow(
    clippy::too_many_lines,
    reason = "C recovery fixture distinguishes oversized Open, cancelled/negative Read and unknown Open with explicit cleanup"
)]
pub(super) fn download_recovery_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::file_service::*;
    use openiec61850_mms::services::{
        LogicalStatus, PhysicalStatus, StatusResponse, encode_status_response_into,
    };
    let originals = [b"recover".as_slice()];
    let name = BorrowedFileName::from_slice(&originals);
    let parts = [OpenIec61850ArenaIdentifier {
        bytes: b"recover".as_ptr(),
        length: 7,
    }];
    let mut progress = OpenIec61850ArenaDownloadProgress::default();
    let mut result = OpenIec61850ArenaDownloadResult::default();
    for case in 0..7 {
        let id = 7500 + case * 10;
        let mut config = download_config();
        if case >= 5 {
            config.maximum_chunks = 1;
        }
        if case == 6 {
            config.maximum_chunk_bytes = 3;
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_begin(
                    arena,
                    len,
                    1,
                    50,
                    config,
                    parts.as_ptr(),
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
            id,
            BorrowedFileRequest::Open { name, position: 0 },
        );
        if case == 3 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_cancel(arena, len, &raw mut progress)
                }),
                0
            );
            assert_eq!(
                (
                    progress.phase,
                    progress.has_pending,
                    progress.open_uncertain,
                    progress.has_handle
                ),
                (5, 0, 1, 0)
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_cleanup(arena, len, 1, 50, &raw mut progress)
                }),
                6
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_end(arena, len, 0, &raw mut progress)
                }),
                6
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_download_end(arena, len, 1, &raw mut progress)
                }),
                0
            );
            assert_eq!(progress.open_uncertain, 1);
            continue;
        }
        download_reply(
            arena,
            len,
            backend,
            peer,
            id,
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: -7,
                attributes: FileAttributes {
                    size: if case == 0 { 4 } else { 3 },
                    last_modified: None,
                },
            }),
            if matches!(case, 0 | 5) { 8 } else { 0 },
            &mut progress,
        );
        if !matches!(case, 0 | 5) {
            if case == 1 {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_status(arena, len, 7600, 50, 0)
                    }),
                    0
                );
                let mut request = drain_client(arena, len, backend);
                assert!(matches!(
                    event(peer, &mut request),
                    BorrowedMmsEvent::Data(_)
                ));
            }
            download_queue(
                arena,
                len,
                backend,
                peer,
                id + 1,
                BorrowedFileRequest::Read(-7),
            );
            if case == 2 {
                let mut response = [0; 256];
                let length = encode_confirmed_error_into(
                    ConfirmedErrorPdu {
                        invoke_id: id + 1,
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
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_accept(arena, len, 1, &raw mut progress)
                    }),
                    6
                );
                let mut negative = OpenIec61850ArenaNegative::default();
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_negative(arena, len, 1, &raw mut negative)
                    }),
                    0
                );
                assert_eq!(negative.invoke_id, id + 1);
            } else {
                if matches!(case, 4 | 6) {
                    download_reply(
                        arena,
                        len,
                        backend,
                        peer,
                        id + 1,
                        BorrowedFileResponse::Read(FileReadResponse {
                            data: if case == 4 { b"abc" } else { b"a" },
                            more_follows: true,
                        }),
                        8,
                        &mut progress,
                    );
                    assert_eq!(
                        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                        0
                    );
                }
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_download_cancel(arena, len, &raw mut progress)
                    }),
                    0
                );
            }
            if case == 1 {
                let mut response = [0; 128];
                let length = encode_status_response_into(
                    7600,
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
                assert_eq!(status.invoke_id, 7600);
            }
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_inspect(arena, len, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (
                progress.phase,
                progress.has_pending,
                progress.has_handle,
                progress.handle,
                progress.open_uncertain
            ),
            (5, 0, 1, -7, 0)
        );
        assert_eq!(progress.accepted_bytes, 0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_end(arena, len, 0, &raw mut progress)
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_download_cleanup(arena, len, 1, 50, &raw mut progress)
            }),
            0
        );
        download_queue(
            arena,
            len,
            backend,
            peer,
            id + 2,
            BorrowedFileRequest::Close(-7),
        );
        download_reply(
            arena,
            len,
            backend,
            peer,
            id + 2,
            BorrowedFileResponse::Closed,
            0,
            &mut progress,
        );
        assert_eq!((progress.phase, progress.has_handle), (7, 0));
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
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized retained C scan checks copied specification, correlation, refusal repair, publication, cancellation and negative cleanup"
)]
pub(super) fn directory_scan_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::file_service::*;
    let mut source = *b"cfg";
    let spec = [OpenIec61850ArenaIdentifier {
        bytes: source.as_ptr(),
        length: 3,
    }];
    let query = OpenIec61850ArenaDirectoryQuery {
        specification: spec.as_ptr(),
        specification_count: 1,
        after: core::ptr::null(),
        after_count: 0,
    };
    let root = OpenIec61850ArenaDirectoryQuery {
        specification: core::ptr::null(),
        specification_count: 0,
        after: core::ptr::null(),
        after_count: 0,
    };
    let mut scan_progress = OpenIec61850ArenaDirectoryScanProgress::default();
    let mut meta = OpenIec61850ArenaDirectoryPage {
        invoke_id: 99,
        ..Default::default()
    };
    let mut entries = [OpenIec61850ArenaDirectoryEntry {
        size: 99,
        ..Default::default()
    }; 2];
    let mut names = [OpenIec61850ArenaIdentifier {
        bytes: core::ptr::null(),
        length: 99,
    }; 2];
    let mut bytes = [0xa5; 16];
    let mut response = [0; 512];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_directory_scan_begin(
                arena,
                len,
                1,
                50,
                directory_scan_config(),
                query,
            )
        }),
        0
    );
    source.fill(b'x'); // Input is ephemeral; every subsequent request must use the copied cfg.
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_close(arena, len, 0) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_file_directory(arena, len, 7309, 50, root)
        }),
        6
    );
    let a = [b"a".as_slice()];
    let b = [b"b".as_slice()];
    let cfg = [b"cfg".as_slice()];
    for (id, name, more) in [(7300, &a[..], true), (7301, &b[..], false)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_take(
                    arena,
                    len,
                    entries.as_mut_ptr(),
                    2,
                    names.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    16,
                    &raw mut meta,
                )
            }),
            6
        );
        assert_eq!(meta.invoke_id, 99);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_next(
                    arena,
                    len,
                    1,
                    id,
                    &raw mut scan_progress,
                )
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
            panic!();
        };
        assert_eq!(
            decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
            (
                id,
                BorrowedFileRequest::Directory {
                    specification: Some(BorrowedFileName::from_slice(&cfg)),
                    after: if id == 7300 {
                        None
                    } else {
                        Some(BorrowedFileName::from_slice(&a))
                    }
                }
            )
        );
        if id == 7301 {
            let duplicate = [BorrowedDirectoryEntry {
                name: BorrowedFileName::from_slice(&a),
                attributes: FileAttributes {
                    size: 1,
                    last_modified: None,
                },
            }];
            let n = encode_file_response_into(
                id,
                BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                    entries: BorrowedDirectoryEntries::from_slice(&duplicate),
                    more_follows: false,
                }),
                FileLimits::default(),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_directory_scan_accept(
                        arena,
                        len,
                        1,
                        &raw mut scan_progress,
                    )
                }),
                8
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_directory_scan_inspect(
                        arena,
                        len,
                        &raw mut scan_progress,
                    )
                }),
                0
            );
            assert_eq!(
                (
                    scan_progress.pages,
                    scan_progress.entries,
                    scan_progress.has_pending,
                    scan_progress.invoke_id
                ),
                (1, 1, 1, id)
            );
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        }
        let page = [BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(name),
            attributes: FileAttributes {
                size: id,
                last_modified: None,
            },
        }];
        let n = encode_file_response_into(
            id,
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&page),
                more_follows: more,
            }),
            FileLimits::default(),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_accept(
                    arena,
                    len,
                    1,
                    &raw mut scan_progress,
                )
            }),
            0
        );
    }
    assert_eq!(
        (
            scan_progress.phase,
            scan_progress.pages,
            scan_progress.entries,
            scan_progress.name_bytes,
            scan_progress.has_pending,
            scan_progress.deadline_ms
        ),
        (2, 2, 2, 2, 0, 50)
    );
    assert_eq!(
        (scan_progress.comparisons, scan_progress.comparison_bytes),
        (1, 2)
    );
    for (ec, nc, bc) in [(1, 2, 16), (2, 1, 16), (2, 2, 1)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_take(
                    arena,
                    len,
                    entries.as_mut_ptr(),
                    ec,
                    names.as_mut_ptr(),
                    nc,
                    bytes.as_mut_ptr(),
                    bc,
                    &raw mut meta,
                )
            }),
            5
        );
        assert_eq!(
            (
                meta.invoke_id,
                meta.more_follows,
                meta.entries,
                meta.components,
                meta.bytes
            ),
            (0, 0, 2, 2, 2)
        );
        assert!(entries.iter().all(|e| e.size == 99));
        assert!(names.iter().all(|n| n.length == 99));
        assert_eq!(bytes, [0xa5; 16]);
    }
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_take(
                    arena,
                    len,
                    entries.as_mut_ptr(),
                    2,
                    names.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    16,
                    &raw mut meta,
                )
            }),
            0
        );
        assert_eq!(&bytes[..2], b"ab");
        assert_eq!(
            (entries[0].component_start, entries[1].component_start),
            (0, 1)
        );
        assert_eq!((entries[0].size, entries[1].size), (7300, 7301));
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_directory_scan_end(arena, len) }),
        0
    );
    // End cancels an owned request; a correlated negative discards partial publication.
    for (id, negative) in [(7310, false), (7320, true)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_begin(
                    arena,
                    len,
                    1,
                    50,
                    directory_scan_config(),
                    root,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_next(
                    arena,
                    len,
                    1,
                    id,
                    &raw mut scan_progress,
                )
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        assert!(matches!(
            event(peer, &mut request),
            BorrowedMmsEvent::Data(_)
        ));
        if negative {
            let n = encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: id,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass { class: 7, value: 3 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_directory_scan_accept(
                        arena,
                        len,
                        1,
                        &raw mut scan_progress,
                    )
                }),
                6
            );
            let mut failure = OpenIec61850ArenaNegative::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_negative(arena, len, 1, &raw mut failure)
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_directory_scan_inspect(
                        arena,
                        len,
                        &raw mut scan_progress,
                    )
                }),
                0
            );
            assert_eq!((scan_progress.phase, scan_progress.has_pending), (3, 0));
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_directory_scan_end(arena, len) }),
            0
        );
    }
    directory_comparison_profile(arena, len, backend, peer, root);
}
pub(super) fn directory_comparison_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    root: OpenIec61850ArenaDirectoryQuery,
) {
    use openiec61850_mms::file_service::*;
    for (id, comparisons, comparison_bytes) in [(7330, 0, 128), (7331, 16, 1)] {
        let mut config = directory_scan_config();
        config.maximum_comparisons = comparisons;
        config.maximum_comparison_bytes = comparison_bytes;
        let mut progress = OpenIec61850ArenaDirectoryScanProgress::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_begin(arena, len, 1, 50, config, root)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_directory_scan_next(arena, len, 1, id, &raw mut progress)
            }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        assert!(matches!(
            event(peer, &mut request),
            BorrowedMmsEvent::Data(_)
        ));
        let names = [[b"a".as_slice()], [b"b".as_slice()]];
        let entries: [_; 2] = core::array::from_fn(|index| BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&names[index]),
            attributes: FileAttributes {
                size: 0,
                last_modified: None,
            },
        });
        let mut response = [0; 256];
        for (page, result) in [(entries.as_slice(), 8), (&[][..], 0)] {
            let length = encode_file_response_into(
                id,
                BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                    entries: BorrowedDirectoryEntries::from_slice(page),
                    more_follows: false,
                }),
                FileLimits::default(),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..length]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_directory_scan_accept(
                        arena,
                        len,
                        1,
                        &raw mut progress,
                    )
                }),
                result
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_directory_scan_inspect(arena, len, &raw mut progress)
                }),
                0
            );
            assert_eq!(
                (
                    progress.entries,
                    progress.comparisons,
                    progress.comparison_bytes
                ),
                (0, 0, 0)
            );
            if result != 0 {
                assert_eq!(
                    (progress.pages, progress.has_pending, progress.invoke_id),
                    (0, 1, id)
                );
                assert_eq!(
                    no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                    0
                );
            } else {
                assert_eq!(
                    (progress.phase, progress.pages, progress.has_pending),
                    (2, 1, 0)
                );
            }
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_directory_scan_end(arena, len) }),
            0
        );
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized C directory verifies exact copied paging, three output quotas, policy refusal and original ID retention"
)]
pub(super) fn directory_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::file_service::*;
    let specification = [OpenIec61850ArenaIdentifier {
        bytes: b"cfg".as_ptr(),
        length: 3,
    }];
    let mut q = OpenIec61850ArenaDirectoryQuery {
        specification: specification.as_ptr(),
        specification_count: 1,
        after: core::ptr::null(),
        after_count: 0,
    };
    let mut entries = [OpenIec61850ArenaDirectoryEntry {
        size: 99,
        ..Default::default()
    }; 2];
    let mut names = [OpenIec61850ArenaIdentifier {
        bytes: core::ptr::null(),
        length: 99,
    }; 3];
    let mut bytes = [0xa5; 64];
    let mut page = OpenIec61850ArenaDirectoryPage {
        invoke_id: 99,
        ..Default::default()
    };
    let mut response = [0u8; 512];
    let first = [b"cfg".as_slice(), b"x".as_slice()];
    let last = [b"a".as_slice()];
    let expected = [
        BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&first),
            attributes: FileAttributes {
                size: 8,
                last_modified: Some(b"20261012000000Z"),
            },
        },
        BorrowedDirectoryEntry {
            name: BorrowedFileName::from_slice(&last),
            attributes: FileAttributes {
                size: 0,
                last_modified: None,
            },
        },
    ];
    let directory = BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
        entries: BorrowedDirectoryEntries::from_slice(&expected),
        more_follows: true,
    });
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_file_directory(arena, len, 7200, 50, q) }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
        panic!();
    };
    let spec = [b"cfg".as_slice()];
    assert_eq!(
        decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
        (
            7200,
            BorrowedFileRequest::Directory {
                specification: Some(BorrowedFileName::from_slice(&spec)),
                after: None
            }
        )
    );
    let n =
        encode_file_response_into(7299, directory, FileLimits::default(), &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_file_directory(
                arena,
                len,
                1,
                2,
                entries.as_mut_ptr(),
                2,
                names.as_mut_ptr(),
                3,
                bytes.as_mut_ptr(),
                64,
                &raw mut page,
            )
        }),
        8
    );
    assert_eq!(page.invoke_id, 99);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
    let n =
        encode_file_response_into(7200, directory, FileLimits::default(), &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_file_directory(
                arena,
                len,
                1,
                1,
                entries.as_mut_ptr(),
                2,
                names.as_mut_ptr(),
                3,
                bytes.as_mut_ptr(),
                64,
                &raw mut page,
            )
        }),
        8
    );
    assert_eq!(page.invoke_id, 99); // Output capacity cannot silently relax the response policy.
    for (ec, nc, bc) in [(1, 3, 64), (2, 2, 64), (2, 3, 19)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_file_directory(
                    arena,
                    len,
                    1,
                    2,
                    entries.as_mut_ptr(),
                    ec,
                    names.as_mut_ptr(),
                    nc,
                    bytes.as_mut_ptr(),
                    bc,
                    &raw mut page,
                )
            }),
            5
        );
        assert_eq!(
            (
                page.invoke_id,
                page.more_follows,
                page.entries,
                page.components,
                page.bytes
            ),
            (7200, 1, 2, 3, 20)
        );
        assert!(entries.iter().all(|e| e.size == 99));
        assert!(names.iter().all(|n| n.length == 99));
        assert_eq!(bytes, [0xa5; 64]);
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_file_directory(arena, len, 7200, 50, q) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_file_directory(
                arena,
                len,
                1,
                2,
                entries.as_mut_ptr(),
                2,
                names.as_mut_ptr(),
                3,
                bytes.as_mut_ptr(),
                64,
                &raw mut page,
            )
        }),
        0
    );
    assert_eq!(
        (
            entries[0].component_start,
            entries[0].component_count,
            entries[0].size,
            entries[0].has_modified,
            entries[0].modified_length
        ),
        (0, 2, 8, 1, 15)
    );
    assert_eq!(
        unsafe { core::slice::from_raw_parts(entries[0].modified, 15) },
        b"20261012000000Z"
    );
    assert_eq!(
        (
            entries[1].component_start,
            entries[1].component_count,
            entries[1].size,
            entries[1].has_modified
        ),
        (2, 1, 0, 0)
    );
    assert!(entries[1].modified.is_null());
    for (actual, expected) in
        names
            .iter()
            .zip([b"cfg".as_slice(), b"x".as_slice(), b"a".as_slice()])
    {
        assert_eq!(
            unsafe { core::slice::from_raw_parts(actual.bytes, actual.length) },
            expected
        );
    }
    q.after = names[2..].as_ptr();
    q.after_count = 1;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_file_directory(arena, len, 7201, 50, q) }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
        panic!();
    };
    assert_eq!(
        decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
        (
            7201,
            BorrowedFileRequest::Directory {
                specification: Some(BorrowedFileName::from_slice(&spec)),
                after: Some(BorrowedFileName::from_slice(&last))
            }
        )
    );
    let n = encode_file_response_into(
        7201,
        BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
            entries: BorrowedDirectoryEntries::from_slice(&[]),
            more_follows: false,
        }),
        FileLimits::default(),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_file_directory(
                arena,
                len,
                1,
                2,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut page,
            )
        }),
        0
    );
    assert_eq!(
        (
            page.invoke_id,
            page.more_follows,
            page.entries,
            page.components,
            page.bytes
        ),
        (7201, 0, 0, 0, 0)
    );
    q.after_count = 0; // Non-NULL absent marker is rejected before admission.
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_file_directory(arena, len, 7202, 50, q) }),
        1
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized file C profile verifies original service contracts, handle ownership and copied retries without allocation"
)]
pub(super) fn file_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    use openiec61850_mms::file_service::*;
    let parts = [
        OpenIec61850ArenaIdentifier {
            bytes: b"cfg".as_ptr(),
            length: 3,
        },
        OpenIec61850ArenaIdentifier {
            bytes: b"x.cid".as_ptr(),
            length: 5,
        },
    ];
    let target = [OpenIec61850ArenaIdentifier {
        bytes: b"new.cid".as_ptr(),
        length: 7,
    }];
    let mut response = [0u8; 512];
    let mut out = OpenIec61850ArenaFileResult::default();
    let mut bytes = [0xa5; 64];
    for operation in 1..=5 {
        let id = 7100 + operation;
        let named = matches!(operation, 1 | 4 | 5);
        let q = OpenIec61850ArenaFileQuery {
            operation,
            handle: if named { 0 } else { -7 },
            position: if operation == 1 { 4 } else { 0 },
            name: if named {
                parts.as_ptr()
            } else {
                core::ptr::null()
            },
            name_count: if named { 2 } else { 0 },
            new_name: if operation == 4 {
                target.as_ptr()
            } else {
                core::ptr::null()
            },
            new_name_count: usize::from(operation == 4),
        };
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_file_request(arena, len, id, 50, q) }),
            0
        );
        let mut request = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
            panic!();
        };
        let (actual, request) = decode_file_request_borrowed(data, FileLimits::default()).unwrap();
        assert_eq!(actual, id);
        let name_parts = [b"cfg".as_slice(), b"x.cid".as_slice()];
        let new_parts = [b"new.cid".as_slice()];
        assert_eq!(
            request,
            match operation {
                1 => BorrowedFileRequest::Open {
                    name: BorrowedFileName::from_slice(&name_parts),
                    position: 4
                },
                2 => BorrowedFileRequest::Read(-7),
                3 => BorrowedFileRequest::Close(-7),
                4 => BorrowedFileRequest::Rename {
                    current: BorrowedFileName::from_slice(&name_parts),
                    new: BorrowedFileName::from_slice(&new_parts)
                },
                _ => BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&name_parts)),
            }
        );
        let value = match operation {
            1 => BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: -7,
                attributes: FileAttributes {
                    size: 8,
                    last_modified: Some(b"20261012000000Z"),
                },
            }),
            2 => BorrowedFileResponse::Read(FileReadResponse {
                data: b"test",
                more_follows: false,
            }),
            3 => BorrowedFileResponse::Closed,
            4 => BorrowedFileResponse::Renamed,
            _ => BorrowedFileResponse::Deleted,
        };
        if operation == 2 {
            let n = encode_file_response_into(
                id,
                BorrowedFileResponse::Closed,
                FileLimits::default(),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            out.invoke_id = 99;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_file(
                        arena,
                        len,
                        1,
                        bytes.as_mut_ptr(),
                        64,
                        &raw mut out,
                    )
                }),
                8
            );
            assert_eq!(out.invoke_id, 99);
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
        }
        let n = encode_file_response_into(id, value, FileLimits::default(), &mut response).unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        if operation <= 2 {
            bytes.fill(0xa5);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_take_file(
                        arena,
                        len,
                        1,
                        bytes.as_mut_ptr(),
                        1,
                        &raw mut out,
                    )
                }),
                5
            );
            assert!(out.bytes.is_null());
            assert_eq!(bytes, [0xa5; 64]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_file_request(arena, len, id, 50, q)
                }),
                6
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_file(
                    arena,
                    len,
                    1,
                    bytes.as_mut_ptr(),
                    64,
                    &raw mut out,
                )
            }),
            0
        );
        assert_eq!((out.invoke_id, out.operation), (id, operation));
        match operation {
            1 => {
                assert_eq!((out.handle, out.size, out.has_modified), (-7, 8, 1));
                assert_eq!(&bytes[..out.length], b"20261012000000Z");
            }
            2 => {
                assert_eq!((out.more_follows, out.length), (0, 4));
                assert_eq!(&bytes[..4], b"test");
            }
            _ => {
                assert_eq!(out.length, 0);
                assert!(out.bytes.is_null());
            }
        }
    }
    let invalid = OpenIec61850ArenaFileQuery {
        operation: 1,
        handle: 0,
        position: 0,
        name: parts.as_ptr(),
        name_count: 17,
        new_name: core::ptr::null(),
        new_name_count: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_file_request(arena, len, 7110, 50, invalid)
        }),
        1
    );
}
