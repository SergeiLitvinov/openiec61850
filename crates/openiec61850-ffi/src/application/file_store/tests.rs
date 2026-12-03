use super::*;
use crate::{OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OK};
use openiec61850_server::fixed_model::FixedModelLimits;
use std::collections::BTreeMap;

#[test]
fn live_file_store_ownership_transfers_only_before_first_poll() {
    use crate::{
        OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Clock, OpenIec61850Listener,
        OpenIec61850ServerCallbacks, OpenIec61850StaticProcessConfig,
        OpenIec61850StaticProcessInput, OpenIec61850Transport,
        openiec61850_ied_server_attach_file_store, openiec61850_ied_server_create_static_transport,
        openiec61850_ied_server_destroy, openiec61850_ied_server_poll,
    };
    use std::ptr;

    unsafe extern "C" fn idle(_: *mut c_void, _: *mut OpenIec61850Transport) -> i32 {
        0
    }
    unsafe extern "C" fn clock(_: *mut c_void) -> u64 {
        1
    }
    unsafe extern "C" fn admit(_: *mut c_void, _: *const u8, _: usize) -> u8 {
        1
    }
    unsafe extern "C" fn authorize(_: *mut c_void, _: u64, _: u32, _: *const u8, _: usize) -> u8 {
        1
    }

    for polled in [false, true] {
        let mut listener_state = Box::<State>::default();
        let listener_context = std::ptr::from_mut(&mut *listener_state).cast();
        let mut store = Box::<State>::default();
        let storage = driver(&mut store);
        let mut server = ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_ied_server_create_static_transport(
                    OpenIec61850StaticProcessInput {
                        vendor: span(b"v"),
                        model: span(b"m"),
                        revision: span(b"r"),
                        variables: ptr::null(),
                        variable_count: 0,
                    },
                    OpenIec61850StaticProcessConfig {
                        max_variables: 1,
                        max_identifier_octets: 256,
                        max_input_octets: 4096,
                    },
                    OpenIec61850Listener {
                        context: listener_context,
                        accept: Some(idle),
                        destroy: Some(destroy),
                    },
                    OpenIec61850Clock {
                        context: ptr::null_mut(),
                        now_ms: Some(clock),
                    },
                    1,
                    OpenIec61850ServerCallbacks {
                        context: ptr::null_mut(),
                        accept: Some(admit),
                        authorize: Some(authorize),
                    },
                    &raw mut server,
                )
            },
            OPENIEC61850_STATUS_OK
        );
        if polled {
            let mut event = u32::MAX;
            assert_eq!(
                unsafe { openiec61850_ied_server_poll(server, &raw mut event) },
                OPENIEC61850_STATUS_OK
            );
            assert_eq!(event, 0);
        }
        let expected = if polled {
            OPENIEC61850_STATUS_INVALID_STATE
        } else {
            OPENIEC61850_STATUS_OK
        };
        assert_eq!(
            unsafe { openiec61850_ied_server_attach_file_store(server, config(), storage, 4096) },
            expected
        );
        assert_eq!(unsafe { state(storage.context) }.calls, 0);
        assert_eq!(unsafe { state(storage.context) }.drops, 0);
        unsafe { openiec61850_ied_server_destroy(server) };
        assert_eq!(store.drops, usize::from(!polled));
        assert_eq!(listener_state.drops, 1);
    }
}

#[derive(Default)]
struct State {
    snapshot_capacity: Option<usize>,
    files: BTreeMap<String, Vec<u8>>,
    calls: usize,
    drops: usize,
    malformed: u8,
    commit_result: i32,
}

#[test]
#[allow(
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "Keep the ordered steps together. Names follow the protocol fields"
)]
fn reverse_upload_disconnect_and_retry_use_the_attached_c_store() {
    use crate::application::log_polling::retained::tests::fixture::Client;
    use crate::{
        OpenIec61850UploadRecovery, openiec61850_ied_client_begin_upload,
        openiec61850_ied_client_upload_recovery,
    };
    use openiec61850_platform::{MonotonicClock, NeverCancel, OperationContext};
    use openiec61850_server::{
        report_control::AssociationId,
        service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService},
    };
    use std::cell::Cell;

    struct Clock;
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            1
        }
    }
    let context = OperationContext::new(1000, &Clock, &NeverCancel);
    let clock = Cell::new(1);
    let mut store = Box::<State>::default();
    let mut model = OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    };
    let storage = driver(&mut store);
    model
        .model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    let mut profile = config();
    profile.service.handles = 1;
    profile.service.handles_per_association = 1;
    profile.service.file_bytes = 1024;
    profile.service.snapshot_bytes = 1024;
    assert_eq!(
        unsafe { openiec61850_model_attach_file_store(&raw mut model, profile, storage, 4096) },
        0
    );
    let content = [0x5a; 513];
    let open = || {
        let client = Client::new(&clock);
        assert_eq!(
            unsafe {
                openiec61850_ied_client_begin_upload(
                    client.ptr,
                    span(b"destination"),
                    span(&content),
                    8,
                    100,
                )
            },
            0
        );
        client
    };
    let mut client = open();
    let owner = AssociationId(1);
    // A reverse Close proves the server has received every data block.
    // Disconnect before the server can consume the locally queued Close response.
    let staged = (0..10000).any(|_| {
        model
            .model
            .pump_connection_association(client.peer.as_mut().unwrap(), context, 1, owner)
            .unwrap();
        assert_ne!(client.poll().kind, 2);
        let mut recovery = OpenIec61850UploadRecovery::default();
        assert_eq!(
            unsafe { openiec61850_ied_client_upload_recovery(client.ptr, &raw mut recovery) },
            0
        );
        if recovery.source_close_queued == 0 {
            return false;
        }
        assert_eq!(recovery.bytes_supplied, 513);
        true
    });
    assert!(staged, "source Close was not queued");
    assert!(store.files.is_empty());
    assert_eq!(store.calls, 0);
    drop(client);
    model.model.disconnect(owner);
    let audit = model
        .model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 2)
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].service, TrackedService::File);
    assert_eq!(audit[0].object_reference, "destination");
    assert!(matches!(audit[0].result, ServiceResult::Failure { .. }));

    let replacement = AssociationId(2);
    let mut client = open();
    let finish = |client: &mut Client, model: &mut FixedMmsModel| {
        (0..10000)
            .find_map(|_| {
                model
                    .pump_connection_association(
                        client.peer.as_mut().unwrap(),
                        context,
                        1,
                        replacement,
                    )
                    .unwrap();
                let event = client.poll();
                (event.kind == 2).then_some(event)
            })
            .expect("reverse upload completion")
    };
    store
        .files
        .insert("destination".into(), b"original".to_vec());
    let rejected = finish(&mut client, &mut model.model);
    assert_eq!(rejected.operation, 6);
    assert_ne!(rejected.status, 0);
    assert_eq!(store.calls, 1);
    assert_eq!(store.files.remove("destination").unwrap(), b"original");
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_upload(
                client.ptr,
                span(b"destination"),
                span(&content),
                8,
                100,
            )
        },
        0
    );
    let completed = finish(&mut client, &mut model.model);
    assert_eq!((completed.operation, completed.status), (6, 0));
    assert_eq!(store.calls, 2);
    assert_eq!(store.files["destination"], content);
    drop(model);
    assert_eq!(store.drops, 1);
}
unsafe fn state<'a>(context: *mut c_void) -> &'a mut State {
    unsafe { &mut *context.cast::<State>() }
}
unsafe fn input<'a>(value: OpenIec61850Bytes) -> &'a [u8] {
    if value.length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(value.data, value.length) }
    }
}
unsafe fn name(value: OpenIec61850Bytes) -> String {
    std::str::from_utf8(unsafe { input(value) })
        .unwrap()
        .to_owned()
}
unsafe extern "C" fn snapshot(
    context: *mut c_void,
    path: OpenIec61850Bytes,
    out: *mut u8,
    capacity: usize,
) -> isize {
    let state = unsafe { state(context) };
    state.calls += 1;
    state.snapshot_capacity = Some(capacity);
    if state.malformed == 3 {
        return isize::try_from(capacity + 1).unwrap();
    }
    let Some(data) = state.files.get(&unsafe { name(path) }) else {
        return -1;
    };
    if data.len() > capacity {
        return -4;
    }
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    isize::try_from(data.len()).unwrap()
}
unsafe extern "C" fn commit(
    context: *mut c_void,
    path: OpenIec61850Bytes,
    data: OpenIec61850Bytes,
    replace: u8,
) -> i32 {
    let state = unsafe { state(context) };
    state.calls += 1;
    if state.commit_result != 0 {
        return state.commit_result;
    }
    let path = unsafe { name(path) };
    if replace == 0 && state.files.contains_key(&path) {
        return -2;
    }
    state.files.insert(path, unsafe { input(data) }.to_vec());
    0
}
unsafe extern "C" fn delete(context: *mut c_void, path: OpenIec61850Bytes) -> i32 {
    let state = unsafe { state(context) };
    state.calls += 1;
    if state.files.remove(&unsafe { name(path) }).is_some() {
        0
    } else {
        -1
    }
}
unsafe extern "C" fn rename(
    context: *mut c_void,
    old: OpenIec61850Bytes,
    new: OpenIec61850Bytes,
) -> i32 {
    let state = unsafe { state(context) };
    state.calls += 1;
    let old = unsafe { name(old) };
    let new = unsafe { name(new) };
    if state.files.contains_key(&new) {
        return -2;
    }
    let Some(data) = state.files.remove(&old) else {
        return -1;
    };
    state.files.insert(new, data);
    0
}
unsafe extern "C" fn next(
    context: *mut c_void,
    prefix: OpenIec61850Bytes,
    after: OpenIec61850Bytes,
    out: *mut u8,
    capacity: usize,
    length: *mut usize,
    size: *mut u32,
) -> i32 {
    let state = unsafe { state(context) };
    state.calls += 1;
    if state.malformed == 1 {
        unsafe { *length = capacity + 1 };
        return 1;
    }
    let prefix = unsafe { name(prefix) };
    let after = unsafe { name(after) };
    let result = if state.malformed == 2 {
        Some(("wrong.bin", 0))
    } else if state.malformed == 4 && after == "files/a" {
        Some(("files/a", 0))
    } else if state.malformed == 5 && after == "files/a" {
        return -3;
    } else {
        state
            .files
            .iter()
            .find(|(n, _)| n.starts_with(&prefix) && n.as_str() > after.as_str())
            .map(|(n, d)| (n.as_str(), d.len()))
    };
    let Some((n, count)) = result else {
        return 0;
    };
    assert!(n.len() <= capacity);
    unsafe {
        std::ptr::copy_nonoverlapping(n.as_ptr(), out, n.len());
        *length = n.len();
        *size = u32::try_from(count).unwrap();
    }
    1
}
unsafe extern "C" fn destroy(context: *mut c_void) {
    unsafe { state(context) }.drops += 1;
}
fn driver(state: &mut State) -> OpenIec61850FileStoreDriver {
    OpenIec61850FileStoreDriver {
        context: std::ptr::from_mut(state).cast(),
        snapshot: Some(snapshot),
        commit: Some(commit),
        delete: Some(delete),
        rename: Some(rename),
        next: Some(next),
        destroy: Some(destroy),
    }
}
fn config() -> OpenIec61850StaticFileServiceProfile {
    OpenIec61850StaticFileServiceProfile {
        service: super::super::OpenIec61850StaticFileService {
            handles: 4,
            handles_per_association: 2,
            snapshot_bytes: 64,
            file_bytes: 64,
            chunk_bytes: 2,
            directory_entries: 4,
        },
        directory_scan_entries: 32,
    }
}
#[test]
fn caller_storage_snapshot_mutations_pagination_and_single_drop() {
    let mut state = Box::<State>::default();
    {
        let mut store = OwnedFileStore(driver(&mut state));
        let a = FilePath::new("files/a.bin").unwrap();
        let b = FilePath::new("files/b.bin").unwrap();
        store
            .commit(&a, FileBytes::from(&b"first"[..]), false)
            .unwrap();
        let retained = store.snapshot(&a, 64).unwrap();
        assert_eq!(
            store.commit(&a, FileBytes::from(&b"bad"[..]), false),
            Err(FileFailure::Exists)
        );
        store
            .commit(&a, FileBytes::from(&b"second"[..]), true)
            .unwrap();
        assert_eq!(&*retained, b"first");
        store.commit(&b, FileBytes::from(&b""[..]), false).unwrap();
        assert_eq!(store.rename(&a, &b), Err(FileFailure::Exists));
        let rows = store.directory("files/", None, 1).unwrap();
        assert_eq!(rows[0].name.as_str(), "files/a.bin");
        let rows = store
            .directory("files/", Some(rows[0].name.as_str()), 2)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].size, 0);
        store.delete(&b).unwrap();
        store.rename(&a, &b).unwrap();
        assert_eq!(store.snapshot(&a, 64).unwrap_err(), FileFailure::Missing);
        assert_eq!(store.snapshot(&b, 1).unwrap_err(), FileFailure::Resource);
        assert_eq!(&*store.snapshot(&b, 64).unwrap(), b"second");
    }
    assert_eq!(state.drops, 1);
}
#[test]
fn malformed_callback_outputs_are_rejected_without_partial_directory() {
    let mut state = Box::<State>::default();
    let store = OwnedFileStore(driver(&mut state));
    state.malformed = 1;
    assert_eq!(
        store.directory("files/", None, 1).unwrap_err(),
        FileFailure::Resource
    );
    state.malformed = 2;
    assert_eq!(
        store.directory("files/", None, 1).unwrap_err(),
        FileFailure::Invalid
    );
    assert_eq!(
        store.directory("", Some("wrong.bin"), 2).unwrap_err(),
        FileFailure::Invalid
    );
    state.malformed = 3;
    assert_eq!(
        store
            .snapshot(&FilePath::new("a").unwrap(), 64)
            .unwrap_err(),
        FileFailure::Resource
    );
    state.files.insert("files/a".into(), b"a".to_vec());
    state.files.insert("files/b".into(), b"bb".to_vec());
    for (mode, expected) in [(4, FileFailure::Invalid), (5, FileFailure::Denied)] {
        state.malformed = mode;
        let before = state.calls;
        assert_eq!(store.directory("files/", None, 2).unwrap_err(), expected);
        assert_eq!(state.calls - before, 2);
    }
    state.malformed = 0;
    let rows = store.directory("files/", None, 2).unwrap();
    assert_eq!(rows[0].name.as_str(), "files/a");
    assert_eq!(rows[1].name.as_str(), "files/b");
    drop(store);
    assert_eq!(state.drops, 1);
}
#[test]
fn attachment_preflight_never_claims_context_on_failure() {
    let mut state = Box::<State>::default();
    let driver = driver(&mut state);
    let mut model = Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    });
    let handle = &raw mut *model;
    let incomplete = OpenIec61850FileStoreDriver {
        snapshot: None,
        ..driver
    };
    assert_eq!(
        unsafe { openiec61850_model_attach_file_store(handle, config(), incomplete, 4096) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_ne!(
        unsafe { openiec61850_model_attach_file_store(handle, config(), driver, 1) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(state.calls, 0);
    assert_eq!(state.drops, 0);
    assert_eq!(
        unsafe { openiec61850_model_attach_file_store(handle, config(), driver, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(state.calls, 0);
    assert_eq!(state.drops, 0);
    assert_eq!(model.model.file_directory_scan_entries(), Some(32));
    assert_eq!(
        unsafe { openiec61850_model_attach_file_store(handle, config(), driver, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(state.calls, 0);
    assert_eq!(state.drops, 0);
    drop(model);
    assert_eq!(state.drops, 1);
}

#[test]
fn attached_c_store_is_called_only_for_authorized_open_and_retains_snapshot() {
    use openiec61850_mms::{error_pdu::decode_confirmed_error, file_service as wire};
    use openiec61850_server::{
        authorization::{AuthenticationEvidence, AuthorizationSubject, DenyAll},
        report_control::AssociationId,
    };

    let mut state = Box::<State>::default();
    state.files.insert("file".into(), b"abcd".to_vec());
    let driver = driver(&mut state);
    let mut model = OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    };
    assert_eq!(
        unsafe { openiec61850_model_attach_file_store(&raw mut model, config(), driver, 4096) },
        OPENIEC61850_STATUS_OK
    );
    let owner = AssociationId(1);
    let foreign = AssociationId(2);
    let subject = AuthorizationSubject {
        association: owner,
        principal: None,
        evidence: AuthenticationEvidence {
            acse: false,
            tls: false,
        },
    };
    let limits = wire::FileLimits::default();
    let mut request = Vec::new();
    wire::encode_file_open_request(
        1,
        &wire::FileName {
            components: vec![b"file"],
        },
        0,
        limits,
        &mut request,
    )
    .unwrap();
    let denied = model
        .model
        .dispatch_authorized(&request, subject, &DenyAll)
        .unwrap();
    assert_eq!(decode_confirmed_error(&denied).unwrap().invoke_id, 1);
    assert_eq!(state.calls, 0);
    let reply = model.model.dispatch_association(&request, owner).unwrap();
    let handle = wire::decode_file_open_response(&reply).unwrap().1.frsm_id;
    assert_eq!(state.calls, 1);
    state.files.insert("file".into(), b"changed".to_vec());
    for (index, expected) in [b"ab", b"cd"].into_iter().enumerate() {
        request.clear();
        let id = u32::try_from(index).unwrap() + 2;
        wire::encode_file_read_request(id, handle, &mut request);
        let denied = model.model.dispatch_association(&request, foreign).unwrap();
        assert_eq!(decode_confirmed_error(&denied).unwrap().invoke_id, id);
        let reply = model.model.dispatch_association(&request, owner).unwrap();
        let (_, read) = wire::decode_file_read_response(&reply, limits).unwrap();
        assert_eq!(read.data, expected);
        assert_eq!(read.more_follows, index == 0);
    }
    model.model.disconnect(owner);
    let disconnected_reply = model.model.dispatch_association(&request, owner).unwrap();
    assert_eq!(
        decode_confirmed_error(&disconnected_reply)
            .unwrap()
            .invoke_id,
        3
    );
    assert_eq!(state.calls, 1);
    drop(model);
    assert_eq!(state.drops, 1);
}

#[test]
#[allow(clippy::similar_names, reason = "Names follow the protocol fields")]
fn c_snapshot_obeys_open_response_budget_and_preserves_slot_on_refusal() {
    use openiec61850_mms::{error_pdu::decode_confirmed_error, file_service as wire};
    use openiec61850_server::{
        files::{FileService, FileServiceLimits},
        report_control::AssociationId,
    };

    let mut state = Box::<State>::default();
    state.files.insert("file".into(), vec![0; 128]);
    let mut service = FileService::new(
        Box::new(OwnedFileStore(driver(&mut state))),
        FileServiceLimits {
            handles: 1,
            handles_per_association: 1,
            snapshot_bytes: 128,
            file_bytes: 128,
            chunk_bytes: 64,
            ..FileServiceLimits::default()
        },
    )
    .unwrap();
    let owner = AssociationId(1);
    let limits = wire::FileLimits::default();
    let mut request = Vec::new();
    wire::encode_file_open_request(
        128,
        &wire::FileName {
            components: vec![b"file"],
        },
        0,
        limits,
        &mut request,
    )
    .unwrap();
    let budget = wire::measure_file_response(
        128,
        wire::BorrowedFileResponse::Open(wire::FileOpenResponse {
            frsm_id: 1,
            attributes: wire::FileAttributes {
                size: 127,
                last_modified: None,
            },
        }),
        limits,
    )
    .unwrap();
    assert!(
        service
            .dispatch_with_response_limit(&request, owner, |_, _| true, 0)
            .is_err()
    );
    assert_eq!(state.snapshot_capacity, None);
    let reply = service
        .dispatch_with_response_limit(&request, owner, |_, _| true, budget)
        .unwrap();
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 128);
    assert_eq!(state.snapshot_capacity, Some(127));
    let reply = service
        .dispatch_with_response_limit(&request, owner, |_, _| true, budget + 1)
        .unwrap();
    let (_, opened) = wire::decode_file_open_response(&reply).unwrap();
    assert_eq!((opened.frsm_id, opened.attributes.size), (1, 128));
    assert_eq!(state.snapshot_capacity, Some(128));
    assert_eq!(state.calls, 2);
    let replacement_owner = AssociationId(2);
    let reply = service
        .dispatch_with_response_limit(&request, replacement_owner, |_, _| true, budget + 1)
        .unwrap();
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 128);
    assert_eq!(state.calls, 2);

    service.disconnect(owner);
    assert_eq!(state.drops, 0);
    let reply = service
        .dispatch_with_response_limit(&request, replacement_owner, |_, _| true, budget + 1)
        .unwrap();
    let (_, replacement) = wire::decode_file_open_response(&reply).unwrap();
    assert_ne!(replacement.frsm_id, opened.frsm_id);
    assert_eq!(replacement.attributes.size, 128);
    assert_eq!(state.calls, 3);

    let mut stale = Vec::new();
    wire::encode_file_read_request(129, opened.frsm_id, &mut stale);
    let reply = service.dispatch(&stale, owner, |_, _| true).unwrap();
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 129);
    drop(service);
    assert_eq!(state.drops, 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Check failure, unchanged files and retry on the same store"
)]
fn c_store_mutation_failure_preserves_files_and_allows_retry() {
    use openiec61850_mms::{error_pdu::decode_confirmed_error, file_service as wire};
    use openiec61850_server::{
        files::{FileService, FileServiceLimits},
        report_control::AssociationId,
    };

    let mut storage = Box::<State>::default();
    let driver = driver(&mut storage);
    let mut store = OwnedFileStore(driver);
    let source = FilePath::new("source").unwrap();
    let target = FilePath::new("target").unwrap();
    store
        .commit(&source, FileBytes::from(&b"original"[..]), false)
        .unwrap();
    for (code, failure) in [
        (-3, FileFailure::Denied),
        (-99, FileFailure::Io),
        (1, FileFailure::Invalid),
    ] {
        unsafe { state(driver.context) }.commit_result = code;
        assert_eq!(
            store.commit(&source, FileBytes::from(&b"replacement"[..]), true),
            Err(failure)
        );
        assert_eq!(&*store.snapshot(&source, 64).unwrap(), b"original");
    }
    unsafe { state(driver.context) }.commit_result = 0;
    store
        .commit(&target, FileBytes::from(&b"occupied"[..]), false)
        .unwrap();
    let mut service = FileService::new(Box::new(store), FileServiceLimits::default()).unwrap();
    let owner = AssociationId(1);
    let limits = wire::FileLimits::default();
    let source_name = wire::FileName {
        components: vec![b"source"],
    };
    let target_name = wire::FileName {
        components: vec![b"target"],
    };
    let mut rename = Vec::new();
    wire::encode_file_rename_request(7, &source_name, &target_name, limits, &mut rename).unwrap();
    let calls = unsafe { state(driver.context) }.calls;
    let mut checked = Vec::new();
    let denied = service
        .dispatch(&rename, owner, |_, path| {
            checked.push(path.to_owned());
            path == "source"
        })
        .unwrap();
    assert_eq!(checked, ["source", "target"]);
    let denied = decode_confirmed_error(&denied).unwrap();
    assert_eq!(denied.invoke_id, 7);
    assert_eq!(denied.service_error.error_class.value, 6);
    let rename_budget =
        wire::measure_file_response(7, wire::BorrowedFileResponse::Renamed, limits).unwrap();
    assert!(
        service
            .dispatch_with_response_limit(&rename, owner, |_, _| true, rename_budget - 1)
            .is_err()
    );
    assert_eq!(unsafe { state(driver.context) }.calls, calls);
    let conflict = service.dispatch(&rename, owner, |_, _| true).unwrap();
    let conflict = decode_confirmed_error(&conflict).unwrap();
    assert_eq!(conflict.invoke_id, 7);
    assert_eq!(conflict.service_error.error_class.value, 8);
    assert_eq!(
        &*service.storage().snapshot(&source, 64).unwrap(),
        b"original"
    );
    assert_eq!(
        &*service.storage().snapshot(&target, 64).unwrap(),
        b"occupied"
    );
    let mut delete = Vec::new();
    wire::encode_file_delete_request(8, &target_name, limits, &mut delete).unwrap();
    let delete_budget =
        wire::measure_file_response(8, wire::BorrowedFileResponse::Deleted, limits).unwrap();
    let calls = unsafe { state(driver.context) }.calls;
    assert!(
        service
            .dispatch_with_response_limit(&delete, owner, |_, _| true, delete_budget - 1)
            .is_err()
    );
    assert_eq!(unsafe { state(driver.context) }.calls, calls);
    let reply = service
        .dispatch_with_response_limit(&delete, owner, |_, _| true, delete_budget)
        .unwrap();
    assert_eq!(wire::decode_file_delete_response(&reply).unwrap(), 8);
    assert_eq!(
        wire::decode_file_rename_response(
            &service
                .dispatch_with_response_limit(&rename, owner, |_, _| true, rename_budget)
                .unwrap()
        )
        .unwrap(),
        7
    );
    assert_eq!(
        &*service.storage().snapshot(&target, 64).unwrap(),
        b"original"
    );
    drop(service);
    assert_eq!(storage.drops, 1);
}
