//! Same file acceptance profiles through the managed public ABI, without a second fixture.
#![allow(
    clippy::too_many_arguments,
    reason = "Test adapters preserve the original public ABI signatures."
)]
use core::ffi::c_void;
#[path = "list_services.rs"]
mod lists;
include!("file_services.rs");
#[path = "stream.rs"]
mod stream_api;
#[path = "upload.rs"]
mod upload_api;
unsafe fn openiec61850_arena_client_discard_data(arena: *mut c_void, length: usize) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_discard_data(arena.cast()) }
}

unsafe fn openiec61850_arena_client_close(arena: *mut c_void, length: usize, release: u32) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_close(arena.cast(), release) }
}

unsafe fn openiec61850_arena_client_take_negative(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaNegative,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_take_negative(arena.cast(), now_ms, out) }
}

unsafe fn openiec61850_arena_client_file_request(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    query: OpenIec61850ArenaFileQuery,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_file_request(arena.cast(), id, deadline_ms, query) }
}

unsafe fn openiec61850_arena_client_take_file(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaFileResult,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_take_file(arena.cast(), now_ms, bytes, capacity, out) }
}

unsafe fn openiec61850_arena_client_file_directory(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    query: OpenIec61850ArenaDirectoryQuery,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_file_directory(arena.cast(), id, deadline_ms, query) }
}

unsafe fn openiec61850_arena_client_take_file_directory(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    maximum_entries: usize,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_take_file_directory(
            arena.cast(),
            now_ms,
            maximum_entries,
            entries,
            entry_capacity,
            names,
            name_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

unsafe fn openiec61850_arena_client_download_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDownloadConfig,
    name: *const OpenIec61850ArenaIdentifier,
    name_count: usize,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_download_begin(
            arena.cast(),
            now_ms,
            deadline_ms,
            config,
            name,
            name_count,
        )
    }
}

unsafe fn openiec61850_arena_client_download_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_next(arena.cast(), now_ms, id, out) }
}

unsafe fn openiec61850_arena_client_download_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_accept(arena.cast(), now_ms, out) }
}

unsafe fn openiec61850_arena_client_download_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_inspect(arena.cast(), out) }
}

unsafe fn openiec61850_arena_client_download_take(
    arena: *mut c_void,
    length: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaDownloadResult,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_take(arena.cast(), bytes, capacity, out) }
}

unsafe fn openiec61850_arena_client_download_cancel(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_cancel(arena.cast(), out) }
}

unsafe fn openiec61850_arena_client_download_cleanup(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_cleanup(arena.cast(), now_ms, deadline_ms, out) }
}

unsafe fn openiec61850_arena_client_download_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_end(arena.cast(), abandon, out) }
}

unsafe fn openiec61850_arena_client_upload_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaUploadConfig,
    query: OpenIec61850ArenaUploadQuery,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_begin(arena.cast(), now_ms, deadline_ms, config, query) }
}

unsafe fn openiec61850_arena_client_upload_start(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_start(arena.cast(), now_ms, id, out) }
}

unsafe fn openiec61850_arena_client_upload_serve(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    read_budget: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_serve(arena.cast(), now_ms, read_budget, out) }
}

unsafe fn openiec61850_arena_client_upload_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_accept(arena.cast(), now_ms, out) }
}

unsafe fn openiec61850_arena_client_upload_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_inspect(arena.cast(), out) }
}

unsafe fn openiec61850_arena_client_upload_cancel(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_cancel(arena.cast(), out) }
}

unsafe fn openiec61850_arena_client_upload_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_upload_end(arena.cast(), abandon, out) }
}

unsafe fn openiec61850_arena_client_status(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    extended_derivation: u32,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_status(arena.cast(), invoke_id, deadline_ms, extended_derivation) }
}

unsafe fn openiec61850_arena_client_take_status(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaStatus,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_take_status(arena.cast(), now_ms, bytes, capacity, out) }
}

unsafe fn openiec61850_arena_client_directory_scan_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDirectoryScanConfig,
    query: OpenIec61850ArenaDirectoryQuery,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_directory_scan_begin(arena.cast(), now_ms, deadline_ms, config, query)
    }
}

unsafe fn openiec61850_arena_client_directory_scan_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_directory_scan_next(arena.cast(), now_ms, id, out) }
}

unsafe fn openiec61850_arena_client_directory_scan_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_directory_scan_accept(arena.cast(), now_ms, out) }
}

unsafe fn openiec61850_arena_client_directory_scan_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_directory_scan_inspect(arena.cast(), out) }
}

unsafe fn openiec61850_arena_client_directory_scan_take(
    arena: *mut c_void,
    length: usize,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_directory_scan_take(
            arena.cast(),
            entries,
            entry_capacity,
            names,
            name_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

unsafe fn openiec61850_arena_client_directory_scan_end(arena: *mut c_void, length: usize) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_directory_scan_end(arena.cast()) }
}

unsafe fn openiec61850_arena_client_download_stream_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDownloadConfig,
    name: *const OpenIec61850ArenaIdentifier,
    name_count: usize,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_download_stream_begin(
            arena.cast(),
            now_ms,
            deadline_ms,
            config,
            name,
            name_count,
        )
    }
}

unsafe fn openiec61850_arena_client_download_stream_read(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaDownloadChunk,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_stream_read(arena.cast(), now_ms, bytes, capacity, out) }
}

unsafe fn openiec61850_arena_client_download_stream_commit(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_download_stream_commit(arena.cast(), now_ms, out) }
}

unsafe fn openiec61850_arena_client_read_batch(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_read_batch(arena.cast(), invoke_id, deadline_ms, members, count) }
}

unsafe fn openiec61850_arena_client_write_batch(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
    values: *const OpenIec61850ArenaValue,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_write_batch(
            arena.cast(),
            invoke_id,
            deadline_ms,
            members,
            count,
            values,
        )
    }
}

unsafe fn openiec61850_arena_client_take_batch(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    results: *mut OpenIec61850ArenaAccessResult,
    result_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaBatchResult,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_take_batch(
            arena.cast(),
            now_ms,
            results,
            result_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

unsafe fn openiec61850_arena_client_read_named(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    name: OpenIec61850ArenaListName,
) -> i32 {
    let _ = length;
    unsafe { openiec61850_client_read_named(arena.cast(), invoke_id, deadline_ms, name) }
}

unsafe fn openiec61850_arena_client_write_named(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    name: OpenIec61850ArenaListName,
    values: *const OpenIec61850ArenaValue,
    count: usize,
) -> i32 {
    let _ = length;
    unsafe {
        openiec61850_client_write_named(arena.cast(), invoke_id, deadline_ms, name, values, count)
    }
}

pub(super) fn profile() {
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut memory = OpenIec61850ArenaClientLayout::default();
    let mut candidate = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_directory_scan_layout(
                config,
                directory_scan_config(),
                &raw mut memory,
            )
        },
        0
    );
    assert_eq!(
        unsafe {
            openiec61850_arena_client_download_layout(config, download_config(), &raw mut candidate)
        },
        0
    );
    memory.bytes = memory.bytes.max(candidate.bytes);
    memory.alignment = memory.alignment.max(candidate.alignment);
    assert_eq!(
        unsafe {
            openiec61850_arena_client_upload_layout(
                config,
                upload_api::config(),
                &raw mut candidate,
            )
        },
        0
    );
    memory.bytes = memory.bytes.max(candidate.bytes);
    memory.alignment = memory.alignment.max(candidate.alignment);
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = server(&mut storage, &mut upper, true);
    let mut c = owned_services::connected(&mut peer, Some(memory));
    let arena = c.raw.cast();
    let len = memory.bytes;
    lists::batch_profile(arena, len, &mut c.backend, &mut peer);
    lists::named_profile(arena, len, &mut c.backend, &mut peer);
    file_profile(arena, len, &mut c.backend, &mut peer);
    directory_profile(arena, len, &mut c.backend, &mut peer);
    directory_scan_profile(arena, len, &mut c.backend, &mut peer);
    download_profile(arena, len, &mut c.backend, &mut peer);
    stream_api::profile(arena, len, &mut c.backend, &mut peer);
    upload_api::profile(arena, len, &mut c.backend, &mut peer);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Verify exact reverse read sizing and final acknowledgement on the original association"
)]
fn managed_upload_fits_reverse_reads_to_negotiated_peer_pdu() {
    use openiec61850_mms::file_service::*;
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let bytes = core::array::from_fn::<_, 160, _>(|i| u8::try_from(i).unwrap());
    let upload = OpenIec61850ArenaUploadConfig {
        maximum_bytes: bytes.len(),
        maximum_chunks: 3,
        maximum_chunk_bytes: bytes.len(),
        source_handle: -7,
    };
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_client_upload_layout(config, upload, &raw mut layout) },
        0
    );
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = server_with_policy(
        &mut storage,
        &mut upper,
        true,
        512,
        ServerPolicy {
            local_detail_called: Some(128),
            ..policy()
        },
    );
    let mut client = owned_services::connected(&mut peer, Some(layout));
    let arena = client.raw.cast();
    let len = layout.bytes;
    let id = 7;
    let limits = FileLimits::default();
    let mut transmit_limit = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_transmit_limit(client.raw, &raw mut transmit_limit)
        }),
        0
    );
    assert_eq!(transmit_limit, 128);
    let calls = client.backend.calls;
    let mut framed = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_framed_transmit_limit(client.raw, &raw mut framed)
        }),
        0
    );
    assert_eq!(framed, transmit_limit);
    assert_eq!(client.backend.calls, calls);
    let long_name = [b'a'; 160];
    let component = OpenIec61850ArenaIdentifier {
        bytes: long_name.as_ptr(),
        length: long_name.len(),
    };
    let query = OpenIec61850ArenaFileQuery {
        operation: 5,
        handle: 0,
        position: 0,
        name: &raw const component,
        name_count: 1,
        new_name: core::ptr::null(),
        new_name_count: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_file_request(client.raw, id, 50, query) }),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let directory = OpenIec61850ArenaDirectoryQuery {
        specification: core::ptr::null(),
        specification_count: 0,
        after: &raw const component,
        after_count: 1,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_file_directory(client.raw, id, 50, directory) }),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(client.backend.calls, calls);
    assert_eq!(
        drain_client(arena, len, &mut client.backend).bytes,
        [] as [u8; 0]
    );
    upload_api::begin_with_config(arena, len, &bytes, upload);
    upload_api::start(arena, len, &mut client.backend, &mut peer, id);
    let parts = [b"a".as_slice(), b"b".as_slice()];
    let name = BorrowedFileName::from_slice(&parts);
    let first_chunk = (1..bytes.len())
        .rev()
        .find(|&size| {
            measure_file_response(
                id,
                BorrowedFileResponse::Read(FileReadResponse {
                    data: &bytes[..size],
                    more_follows: true,
                }),
                limits,
            )
            .unwrap()
                <= transmit_limit
        })
        .unwrap();
    let turns = [
        (
            BorrowedFileRequest::Open { name, position: 0 },
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: -7,
                attributes: FileAttributes {
                    size: 160,
                    last_modified: None,
                },
            }),
        ),
        (
            BorrowedFileRequest::Read(-7),
            BorrowedFileResponse::Read(FileReadResponse {
                data: &bytes[..first_chunk],
                more_follows: true,
            }),
        ),
        (
            BorrowedFileRequest::Read(-7),
            BorrowedFileResponse::Read(FileReadResponse {
                data: &bytes[first_chunk..],
                more_follows: false,
            }),
        ),
        (BorrowedFileRequest::Close(-7), BorrowedFileResponse::Closed),
    ];
    let mut progress = OpenIec61850ArenaUploadProgress::default();
    for (request, expected) in turns {
        upload_api::receive_request(arena, len, &mut client.backend, &mut peer, id, request);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_client_upload_serve(client.raw, 1, bytes.len(), &raw mut progress)
            }),
            0
        );
        let BorrowedMmsEvent::Data(data) = event(
            &mut peer,
            &mut drain_client(arena, len, &mut client.backend),
        ) else {
            panic!("missing reverse response")
        };
        assert_eq!(
            decode_file_response_borrowed(data, limits).unwrap(),
            (id, expected)
        );
        assert_eq!(
            (
                progress.has_saved_reverse,
                progress.invoke_id,
                progress.has_pending
            ),
            (0, id, 1)
        );
    }
    assert_eq!(
        (
            progress.supplied_bytes,
            progress.chunks,
            progress.source_close_queued
        ),
        (160, 2, 1)
    );
    upload_api::acknowledgement(arena, len, &mut client.backend, &mut peer, id, 0);
}
