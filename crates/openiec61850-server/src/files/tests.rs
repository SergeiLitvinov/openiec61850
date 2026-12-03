//! Original response-budget and mutation acceptance; PROVISIONAL file error profile.
use super::*;
const OWNER: AssociationId = AssociationId(1);

#[test]
fn memory_store_refusals_preserve_quota_and_open_snapshots() {
    let mut store = MemoryFileStore::new(2, 8).unwrap();
    let source = FilePath::new("folder/source").unwrap();
    let target = FilePath::new("folder/target").unwrap();
    let spare = FilePath::new("folder/spare").unwrap();
    store
        .commit(&source, FileBytes::from(&b"old!"[..]), false)
        .unwrap();
    store
        .commit(&target, FileBytes::from(&b"keep"[..]), false)
        .unwrap();
    let snapshot = store.snapshot(&source, 4).unwrap();
    assert_eq!(store.rename(&source, &target), Err(FileFailure::Exists));
    assert_eq!(
        store.commit(&source, FileBytes::from(&b"large"[..]), true),
        Err(FileFailure::Resource)
    );
    assert_eq!(
        store.commit(&spare, FileBytes::from(&b""[..]), false),
        Err(FileFailure::Resource)
    );
    assert_eq!(&*store.snapshot(&source, 4).unwrap(), b"old!");
    assert_eq!(&*store.snapshot(&target, 4).unwrap(), b"keep");
    store.delete(&target).unwrap();
    store
        .commit(&source, FileBytes::from(&b"new bytes"[..7]), true)
        .unwrap();
    store.rename(&source, &target).unwrap();
    store
        .commit(&spare, FileBytes::from(&b"x"[..]), false)
        .unwrap();
    assert_eq!(&*snapshot, b"old!");
    assert_eq!(&*store.snapshot(&target, 7).unwrap(), b"new byt");
    assert!(matches!(
        store.snapshot(&source, 8),
        Err(FileFailure::Missing)
    ));
}

#[test]
fn file_error_reply_matches_legacy_wire_at_the_exact_budget() {
    for id in [0, 127, 128, u32::MAX] {
        for failure in [
            FileFailure::Name,
            FileFailure::Missing,
            FileFailure::Exists,
            FileFailure::Denied,
            FileFailure::Resource,
            FileFailure::Invalid,
            FileFailure::Io,
        ] {
            let expected = failure_response(id, failure).unwrap();
            let length = expected.len();
            assert_eq!(
                bounded_failure_response(id, failure, length, RESPONSE_BYTES_RESOURCE).unwrap(),
                expected
            );
            assert!(matches!(
                bounded_failure_response(id, failure, length - 1, RESPONSE_BYTES_RESOURCE),
                Err(wire::FileError::ResourceLimitExceeded { limit, .. }) if limit == length - 1
            ));
        }
    }
}

fn service(data: &[u8]) -> FileService {
    let mut store = MemoryFileStore::new(16, 65536).unwrap();
    store
        .commit(
            &FilePath::new("file.bin").unwrap(),
            FileBytes::from(data),
            false,
        )
        .unwrap();
    FileService::new(
        Box::new(store),
        FileServiceLimits {
            chunk_bytes: 2000,
            ..FileServiceLimits::default()
        },
    )
    .unwrap()
}
fn open(
    service: &mut FileService,
    id: u32,
    position: u32,
    maximum: usize,
) -> Result<Vec<u8>, wire::FileError> {
    let mut bytes = Vec::new();
    wire::encode_file_open_request(
        id,
        &wire::FileName {
            components: vec![b"file.bin"],
        },
        position,
        wire::FileLimits::default(),
        &mut bytes,
    )
    .unwrap();
    service.dispatch_with_response_limit(&bytes, OWNER, |_, _| true, maximum)
}
fn read(
    service: &mut FileService,
    id: u32,
    handle: i32,
    maximum: usize,
) -> Result<Vec<u8>, wire::FileError> {
    let mut bytes = Vec::new();
    wire::encode_file_read_request(id, handle, &mut bytes);
    service.dispatch_with_response_limit(&bytes, OWNER, |_, _| true, maximum)
}
#[test]
fn reads_fit_complete_ber_pdu_keep_exact_bytes_and_finish_without_stalling() {
    let data = (0..3500)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<_>>();
    for id in [127, 128, u32::MAX] {
        for maximum in [32, 128, 255, 256, 512] {
            let mut service = service(&data);
            let bytes = open(&mut service, id, 0, usize::MAX).unwrap();
            let handle = wire::decode_file_open_response(&bytes).unwrap().1.frsm_id;
            let mut received = Vec::new();
            loop {
                let bytes = read(&mut service, id, handle, maximum).unwrap();
                assert!(bytes.len() <= maximum);
                let (_, chunk) =
                    wire::decode_file_read_response(&bytes, wire::FileLimits::default()).unwrap();
                assert_ne!(chunk.data, []);
                assert!(chunk.data.len() <= 2000);
                received.extend_from_slice(chunk.data);
                if !chunk.more_follows {
                    break;
                }
                // Largest fitting prefix, including the changing BER length fields.
                let next_count = chunk.data.len() + 1;
                let mut next = Vec::new();
                wire::encode_file_read_response(
                    id,
                    wire::FileReadResponse {
                        data: &vec![0; next_count],
                        more_follows: next_count < data.len() - received.len() + chunk.data.len(),
                    },
                    &mut next,
                );
                assert!(next.len() > maximum);
            }
            assert_eq!(received, data);
            let bytes = read(&mut service, id, handle, maximum).unwrap();
            let (_, end) =
                wire::decode_file_read_response(&bytes, wire::FileLimits::default()).unwrap();
            assert_eq!(end.data, []);
            assert!(!end.more_follows);
        }
    }
}
#[test]
fn failed_open_read_and_close_preserve_handle_ids_retained_bytes_and_cursor() {
    let mut service = service(b"abcdef");
    assert!(open(&mut service, 1, 0, 0).is_err());
    assert_eq!(service.next_handle, 1);
    assert_eq!(service.retained, 0);
    assert!(service.handles.is_empty());
    let bytes = open(&mut service, 1, 2, 1024).unwrap();
    let handle = wire::decode_file_open_response(&bytes).unwrap().1.frsm_id;
    assert_eq!(handle, 1);
    assert!(read(&mut service, 2, handle, 0).is_err());
    assert_eq!(service.handles[&handle].position, 2);
    let mut bytes = Vec::new();
    wire::encode_file_read_response(
        2,
        wire::FileReadResponse {
            data: &[],
            more_follows: true,
        },
        &mut bytes,
    );
    // Do not publish an empty continued read even when its header could fit.
    let result = read(&mut service, 2, handle, bytes.len());
    assert!(
        result.is_err()
            || openiec61850_mms::error_pdu::decode_confirmed_error(&result.unwrap()).is_ok()
    );
    assert_eq!(service.handles[&handle].position, 2);
    let mut close = Vec::new();
    wire::encode_file_close_request(3, handle, &mut close);
    assert!(
        service
            .dispatch_with_response_limit(&close, OWNER, |_, _| true, 0)
            .is_err()
    );
    assert_eq!(service.retained, 6);
    assert!(service.handles.contains_key(&handle));
    let bytes = read(&mut service, 4, handle, 64).unwrap();
    assert_eq!(
        wire::decode_file_read_response(&bytes, wire::FileLimits::default())
            .unwrap()
            .1
            .data,
        b"cdef"
    );
    service
        .dispatch_with_response_limit(&close, OWNER, |_, _| true, 64)
        .unwrap();
    assert_eq!(service.retained, 0);
    assert!(service.handles.is_empty());
}
#[test]
fn open_checks_minimum_response_before_consulting_storage() {
    let mut service = service(b"");
    service
        .storage()
        .delete(&FilePath::new("file.bin").unwrap())
        .unwrap();
    let error_code = |bytes: &[u8]| {
        openiec61850_mms::error_pdu::decode_confirmed_error(bytes)
            .unwrap()
            .service_error
            .error_class
            .value
    };
    let missing = open(&mut service, 128, 0, 64).unwrap();
    assert_eq!(error_code(&missing), 7);
    let resource = open(&mut service, 128, 0, missing.len()).unwrap();
    assert_eq!(error_code(&resource), 9);
    assert_eq!(service.next_handle, 1);
}

#[test]
fn open_snapshot_budget_tracks_the_ber_size_width() {
    let response = |size| wire::FileOpenResponse {
        frsm_id: 1,
        attributes: wire::FileAttributes {
            size,
            last_modified: None,
        },
    };
    let budget = wire::measure_file_response(
        128,
        wire::BorrowedFileResponse::Open(response(127)),
        wire::FileLimits::default(),
    )
    .unwrap();
    assert_eq!(
        response_budget::open_snapshot_limit(128, response(0), 200, budget),
        Ok(127)
    );
    let mut service = service(&[0; 128]);
    let refused = open(&mut service, 128, 0, budget).unwrap();
    assert_eq!(
        openiec61850_mms::error_pdu::decode_confirmed_error(&refused)
            .unwrap()
            .service_error
            .error_class
            .value,
        9
    );
    assert_eq!(service.retained, 0);
    let response = open(&mut service, 128, 0, budget + 1).unwrap();
    let (_, opened) = wire::decode_file_open_response(&response).unwrap();
    assert_eq!((opened.frsm_id, opened.attributes.size), (1, 128));
}

#[test]
fn open_reuses_snapshot_quota_only_after_close() {
    let mut service = service(b"abcdef");
    service.limits.file_bytes = 8;
    service.limits.snapshot_bytes = 11;
    let first = open(&mut service, 1, 0, 64).unwrap();
    let (_, first) = wire::decode_file_open_response(&first).unwrap();
    let refused = open(&mut service, 2, 0, 64).unwrap();
    assert!(openiec61850_mms::error_pdu::decode_confirmed_error(&refused).is_ok());
    assert_eq!(service.retained, 6);
    assert_eq!(service.handles.len(), 1);

    let mut close = Vec::new();
    wire::encode_file_close_request(3, first.frsm_id, &mut close);
    service.dispatch(&close, OWNER, |_, _| true).unwrap();
    let retry = open(&mut service, 4, 0, 64).unwrap();
    let (_, retry) = wire::decode_file_open_response(&retry).unwrap();
    assert_eq!(retry.frsm_id, first.frsm_id + 1);
}

#[test]
fn disconnect_reclaims_only_its_handles_and_pending_upload_reservation() {
    let mut service = service(b"abcdef");
    service.limits.file_bytes = 8;
    service.limits.snapshot_bytes = 20;
    let survivor = AssociationId(2);
    let newcomer = AssociationId(3);
    let first = open(&mut service, 1, 0, 64).unwrap();
    let (_, first) = wire::decode_file_open_response(&first).unwrap();
    let mut request = Vec::new();
    wire::encode_file_open_request(
        2,
        &wire::FileName {
            components: vec![b"file.bin"],
        },
        2,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    let second = service.dispatch(&request, survivor, |_, _| true).unwrap();
    let (_, second) = wire::decode_file_open_response(&second).unwrap();
    let upload = service
        .begin_upload(
            OWNER,
            3,
            wire::BorrowedFileName::from_component(b"source.bin"),
            wire::BorrowedFileName::from_component(b"destination.bin"),
            true,
            100,
            128,
        )
        .unwrap();
    assert!(matches!(upload, UploadAction::Request(_)));
    assert_eq!(service.retained, 20);
    let refused = service.dispatch(&request, newcomer, |_, _| true).unwrap();
    assert!(openiec61850_mms::error_pdu::decode_confirmed_error(&refused).is_ok());

    service.disconnect(OWNER);
    service.disconnect(OWNER);
    assert_eq!(service.retained, 6);
    assert!(service.pending_upload_destination(OWNER).is_none());
    assert!(service.handle_reference(OWNER, first.frsm_id).is_none());
    assert_eq!(
        service
            .storage()
            .snapshot(&FilePath::new("destination.bin").unwrap(), 8),
        Err(FileFailure::Missing)
    );

    let retry = service.dispatch(&request, newcomer, |_, _| true).unwrap();
    let (_, retry) = wire::decode_file_open_response(&retry).unwrap();
    assert_eq!(retry.frsm_id, second.frsm_id + 1);
    assert_eq!(service.retained, 12);
    request.clear();
    wire::encode_file_read_request(4, second.frsm_id, &mut request);
    let reply = service.dispatch(&request, survivor, |_, _| true).unwrap();
    let (_, contents) =
        wire::decode_file_read_response(&reply, wire::FileLimits::default()).unwrap();
    assert_eq!(contents.data, b"cdef");
    assert!(!contents.more_follows);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn mutation_replies_are_preflighted_and_authorization_still_precedes_storage() {
    let mut service = service(b"source");
    let opened = open(&mut service, 1, 0, 64).unwrap();
    let handle = wire::decode_file_open_response(&opened).unwrap().1.frsm_id;
    let old = wire::FileName {
        components: vec![b"file.bin"],
    };
    let new = wire::FileName {
        components: vec![b"new.bin"],
    };
    let mut rename = Vec::new();
    wire::encode_file_rename_request(1, &old, &new, wire::FileLimits::default(), &mut rename)
        .unwrap();
    assert!(
        service
            .dispatch_with_response_limit(&rename, OWNER, |_, _| true, 0)
            .is_err()
    );
    assert!(
        service
            .storage()
            .snapshot(&FilePath::new("file.bin").unwrap(), 64)
            .is_ok()
    );
    assert_eq!(
        service
            .storage()
            .snapshot(&FilePath::new("new.bin").unwrap(), 64),
        Err(FileFailure::Missing)
    );
    let mut authorized_paths = Vec::new();
    let denied = service
        .dispatch_with_response_limit(
            &rename,
            OWNER,
            |kind, path| {
                assert_eq!(kind, AuthorizedService::FileWrite);
                authorized_paths.push(String::from(path));
                path == "file.bin"
            },
            64,
        )
        .unwrap();
    assert!(openiec61850_mms::error_pdu::decode_confirmed_error(&denied).is_ok());
    assert_eq!(authorized_paths, ["file.bin", "new.bin"]);
    let target = FilePath::new("new.bin").unwrap();
    assert_eq!(
        service.storage().snapshot(&target, 64),
        Err(FileFailure::Missing)
    );
    service
        .storage()
        .commit(&target, Arc::from(&b"existing"[..]), false)
        .unwrap();
    let collision = service.dispatch(&rename, OWNER, |_, _| true).unwrap();
    assert!(openiec61850_mms::error_pdu::decode_confirmed_error(&collision).is_ok());
    assert_eq!(
        &*service.storage().snapshot(&target, 64).unwrap(),
        b"existing"
    );
    assert_eq!(
        &*service
            .storage()
            .snapshot(&FilePath::new("file.bin").unwrap(), 64)
            .unwrap(),
        b"source"
    );
    service.storage().delete(&target).unwrap();
    service
        .dispatch_with_response_limit(&rename, OWNER, |_, _| true, 64)
        .unwrap();
    let mut delete = Vec::new();
    wire::encode_file_delete_request(2, &new, wire::FileLimits::default(), &mut delete).unwrap();
    assert!(
        service
            .dispatch_with_response_limit(&delete, OWNER, |_, _| true, 0)
            .is_err()
    );
    assert_eq!(
        &*service
            .storage()
            .snapshot(&FilePath::new("new.bin").unwrap(), 64)
            .unwrap(),
        b"source"
    );
    service
        .dispatch_with_response_limit(&delete, OWNER, |_, _| true, 64)
        .unwrap();
    assert_eq!(
        service
            .storage()
            .snapshot(&FilePath::new("new.bin").unwrap(), 64),
        Err(FileFailure::Missing)
    );
    let retained = read(&mut service, 3, handle, 64).unwrap();
    assert_eq!(
        wire::decode_file_read_response(&retained, wire::FileLimits::default())
            .unwrap()
            .1
            .data,
        b"source"
    );
}
#[test]
fn directory_pages_fit_whole_response_and_resume_from_exact_name_without_omissions() {
    let mut service = service(b"data");
    let names = [
        "a-long-name-000000000000000000000000.bin",
        "b-long-name-000000000000000000000000.bin",
        "c-long-name-000000000000000000000000.bin",
        "file.bin",
    ];
    for name in &names[..3] {
        service
            .storage()
            .commit(
                &FilePath::new(name).unwrap(),
                FileBytes::from(b"x".as_slice()),
                false,
            )
            .unwrap();
    }
    let mut after: Option<Vec<u8>> = None;
    let mut observed = Vec::new();
    loop {
        let marker = after.as_ref().map(|name| wire::FileName {
            components: vec![name.as_slice()],
        });
        let mut request = Vec::new();
        wire::encode_file_directory_request(
            128,
            None,
            marker.as_ref(),
            wire::FileLimits::default(),
            &mut request,
        )
        .unwrap();
        let bytes = service
            .dispatch_with_response_limit(&request, OWNER, |_, _| true, 80)
            .unwrap();
        assert!(bytes.len() <= 80);
        let (_, page) =
            wire::decode_file_directory_response(&bytes, wire::FileLimits::default()).unwrap();
        assert_ne!(
            page.entries,
            [] as [openiec61850_mms::file_service::DirectoryEntry<'_>; 0]
        );
        observed.extend(
            page.entries
                .iter()
                .map(|entry| entry.name.components.concat()),
        );
        after = page
            .entries
            .last()
            .map(|entry| entry.name.components.concat());
        if !page.more_follows {
            break;
        }
    }
    assert_eq!(observed, names.map(|name| name.as_bytes().to_vec()));
}

#[test]
fn small_directory_budget_stops_after_one_visible_lookahead() {
    let mut service = service(b"data");
    for name in ["a", "b", "c"] {
        service
            .storage()
            .commit(
                &FilePath::new(name).unwrap(),
                FileBytes::from(&b""[..]),
                false,
            )
            .unwrap();
    }
    let entry = [wire::BorrowedDirectoryEntry {
        name: wire::BorrowedFileName::from_component(b"a"),
        attributes: wire::FileAttributes {
            size: 0,
            last_modified: None,
        },
    }];
    let limits = wire::FileLimits::default();
    let budget = wire::measure_file_response(
        128,
        wire::BorrowedFileResponse::Directory(wire::BorrowedFileDirectoryResponse {
            entries: wire::BorrowedDirectoryEntries::from_slice(&entry),
            more_follows: true,
        }),
        limits,
    )
    .unwrap();
    let mut request = Vec::new();
    wire::encode_file_directory_request(128, None, None, limits, &mut request).unwrap();
    let mut authorized = Vec::new();
    let reply = service
        .dispatch_with_response_limit(
            &request,
            OWNER,
            |_, name| {
                authorized.push(String::from(name));
                true
            },
            budget,
        )
        .unwrap();
    let (_, page) = wire::decode_file_directory_response(&reply, limits).unwrap();
    assert_eq!(authorized, ["", "a", "b"]);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name.components, [b"a"]);
    assert!(page.more_follows);
}

#[test]
fn directory_stops_on_the_first_visible_nonfitting_name_before_scan_quota() {
    let names = [
        "a-long-name-000000000000000000000000.bin",
        "b-long-name-000000000000000000000000.bin",
        "c-hidden",
        "d-hidden",
    ];
    let mut store = MemoryFileStore::new(4, 16).unwrap();
    for name in names {
        store
            .commit(
                &FilePath::new(name).unwrap(),
                FileBytes::from(&b"x"[..]),
                false,
            )
            .unwrap();
    }
    let mut service = FileService::new(
        Box::new(store),
        FileServiceLimits {
            directory_entries: 2,
            ..Default::default()
        },
    )
    .unwrap();
    service.set_directory_scan_entries(3).unwrap();
    let limits = wire::FileLimits::default();
    let entry = [wire::BorrowedDirectoryEntry {
        name: wire::BorrowedFileName::from_component(names[0].as_bytes()),
        attributes: wire::FileAttributes {
            size: 1,
            last_modified: None,
        },
    }];
    let budget = |more_follows| {
        wire::measure_file_response(
            128,
            wire::BorrowedFileResponse::Directory(wire::BorrowedFileDirectoryResponse {
                entries: wire::BorrowedDirectoryEntries::from_slice(&entry),
                more_follows,
            }),
            limits,
        )
        .unwrap()
    };
    let mut request = Vec::new();
    wire::encode_file_directory_request(128, None, None, limits, &mut request).unwrap();
    let mut checked = Vec::new();
    let reply = service
        .dispatch_with_response_limit(
            &request,
            OWNER,
            |_, name| {
                checked.push(name.to_owned());
                !name.ends_with("hidden")
            },
            budget(true),
        )
        .unwrap();
    assert_eq!(checked, ["", names[0], names[1]]);
    let (_, first) = wire::decode_file_directory_response(&reply, limits).unwrap();
    assert!(first.more_follows);
    assert_eq!(first.entries[0].name.components, [names[0].as_bytes()]);

    let prefix = wire::FileName {
        components: vec![b"b"],
    };
    let mut other = Vec::new();
    wire::encode_file_directory_request(128, Some(&prefix), None, limits, &mut other).unwrap();
    let reply = service
        .dispatch_with_response_limit(&other, AssociationId(2), |_, _| true, budget(false))
        .unwrap();
    let (_, page) = wire::decode_file_directory_response(&reply, limits).unwrap();
    assert!(!page.more_follows);
    assert_eq!(page.entries[0].name.components, [names[1].as_bytes()]);

    let mut continuation = Vec::new();
    wire::encode_file_directory_request(
        128,
        None,
        Some(&first.entries[0].name),
        limits,
        &mut continuation,
    )
    .unwrap();
    let reply = service
        .dispatch_with_response_limit(
            &continuation,
            OWNER,
            |_, name| !name.ends_with("hidden"),
            budget(false),
        )
        .unwrap();
    assert_eq!(reply.len(), budget(false));
    let (_, final_page) = wire::decode_file_directory_response(&reply, limits).unwrap();
    assert!(!final_page.more_follows);
    assert_eq!(final_page.entries[0].name.components, [names[1].as_bytes()]);
}

#[test]
fn empty_file_and_unfittable_directory_do_not_emit_continuing_empty_pages() {
    let mut service = service(&[]);
    let bytes = open(&mut service, 1, 0, 64).unwrap();
    let handle = wire::decode_file_open_response(&bytes).unwrap().1.frsm_id;
    let bytes = read(&mut service, 2, handle, 64).unwrap();
    let (_, chunk) = wire::decode_file_read_response(&bytes, wire::FileLimits::default()).unwrap();
    assert_eq!(chunk.data, []);
    assert!(!chunk.more_follows);
    let mut directory = Vec::new();
    wire::encode_file_directory_request(3, None, None, wire::FileLimits::default(), &mut directory)
        .unwrap();
    let mut empty = Vec::new();
    wire::encode_file_directory_response(
        3,
        &wire::FileDirectoryResponse {
            entries: vec![],
            more_follows: true,
        },
        wire::FileLimits::default(),
        &mut empty,
    )
    .unwrap();
    let mut checked = Vec::new();
    let _ = service.dispatch_with_response_limit(
        &directory,
        OWNER,
        |_, name| {
            checked.push(name.to_owned());
            true
        },
        0,
    );
    assert_eq!(checked, [""]);
    let result = service.dispatch_with_response_limit(&directory, OWNER, |_, _| true, empty.len());
    assert!(
        result.is_err()
            || openiec61850_mms::error_pdu::decode_confirmed_error(&result.unwrap()).is_ok()
    );
}

#[test]
fn memory_directory_seeks_to_prefix_or_exclusive_marker() {
    let mut store = MemoryFileStore::new(16, 65536).unwrap();
    for name in ["a", "logs", "logs/a", "logs/b", "logs2", "z"] {
        store
            .commit(
                &FilePath::new(name).unwrap(),
                FileBytes::from(&b"x"[..]),
                false,
            )
            .unwrap();
    }
    let names = |prefix, after, maximum| {
        store
            .directory(prefix, after, maximum)
            .unwrap()
            .into_iter()
            .map(|entry| entry.name.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(names("logs/", Some("a"), 2), ["logs/a", "logs/b"]);
    assert_eq!(names("logs/", Some("logs/a"), 2), ["logs/b"]);
    assert_eq!(names("logs/", Some("logs/aa"), 2), ["logs/b"]);
    assert_eq!(names("logs/", Some("logs2"), 2), [] as [String; 0]);
    assert_eq!(names("", None, 2), ["a", "logs"]);
}

#[test]
fn protected_directory_filters_before_visible_pagination_and_keeps_backend_progress() {
    let mut store = MemoryFileStore::new(16, 65536).unwrap();
    for name in [
        "a-hidden",
        "b-visible",
        "c-hidden",
        "d-visible",
        "e-visible",
    ] {
        store
            .commit(
                &FilePath::new(name).unwrap(),
                FileBytes::from(&b"v"[..]),
                false,
            )
            .unwrap();
    }
    let mut service = FileService::new(
        Box::new(store),
        FileServiceLimits {
            directory_entries: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let mut policy = |_: AuthorizedService, name: &str| name.ends_with("visible");
    let (page, more) = service
        .protected_directory("", None, 1, 1, usize::MAX, &mut policy)
        .unwrap();
    assert_eq!(page[0].name.as_str(), "b-visible");
    assert!(more);
    let (page, more) = service
        .protected_directory("", Some("b-visible"), 1, 1, usize::MAX, &mut policy)
        .unwrap();
    assert_eq!(page[0].name.as_str(), "d-visible");
    assert!(more);
    let (page, more) = service
        .protected_directory("", Some("d-visible"), 1, 1, usize::MAX, &mut policy)
        .unwrap();
    assert_eq!(page[0].name.as_str(), "e-visible");
    assert!(!more);
    assert!(
        service
            .protected_directory("", None, 1, 1, usize::MAX, &mut |_, _| false)
            .unwrap()
            .0
            .is_empty()
    );
    service.set_directory_scan_entries(2).unwrap();
    assert!(matches!(
        service.protected_directory("", None, 1, 1, usize::MAX, &mut policy),
        Err(FileFailure::Resource)
    ));
    assert_eq!(service.directory_scan_entries(), 2);
    let mut checked = Vec::new();
    let (page, more) = service
        .protected_directory("", Some("c-hidden"), 1, 1, usize::MAX, &mut |_, name| {
            checked.push(name.to_owned());
            name == "e-visible"
        })
        .unwrap();
    assert_eq!(checked, ["d-visible", "e-visible"]);
    assert_eq!(page[0].name.as_str(), "e-visible");
    assert!(!more);

    checked.clear();
    assert!(matches!(
        service.protected_directory("", Some("b-visible"), 1, 1, usize::MAX, &mut |_, name| {
            checked.push(name.to_owned());
            false
        }),
        Err(FileFailure::Resource)
    ));
    assert_eq!(checked, ["c-hidden", "d-visible"]);
}

#[cfg(not(feature = "std"))]
use alloc::borrow::ToOwned;
