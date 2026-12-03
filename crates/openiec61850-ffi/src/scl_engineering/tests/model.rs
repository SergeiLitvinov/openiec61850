use super::bytes;
use super::*;
use crate::*;
use std::ffi::c_void;

fn selection() -> OpenIec61850SclEngineeringModelSelection {
    OpenIec61850SclEngineeringModelSelection {
        ied: bytes(b"TestIED"),
        access_point: bytes(b"AP1"),
    }
}
#[test]
fn graph_model_retains_origin_and_values_after_graph_destruction() {
    let source = source();
    let graph = create(source.as_bytes());
    let foreign = create(source.as_bytes());
    let mut model = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, selection(), &raw mut model) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_model_check_engineering(model, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_model_check_engineering(model, foreign) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_model_check_engineering(model, model.cast()) },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_check_engineering(ptr::null(), graph) },
        ARGUMENT
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_engineering_destroy(foreign);
    }
    assert_eq!(
        unsafe {
            openiec61850_model_read(model, bytes(b"TestIEDLD0/LLN0.Mod.stVal"), bytes(b"ST"))
        },
        0
    );
    let mut data = [0; 8];
    let mut size = 0;
    assert_eq!(
        unsafe { openiec61850_model_result(model, data.as_mut_ptr(), data.len(), &raw mut size) },
        0
    );
    assert_eq!(&data[..size], &[0x83, 1, 0]);
    assert_eq!(
        unsafe {
            openiec61850_model_update(
                model,
                bytes(b"TestIEDLD0/LLN0.Mod.stVal"),
                bytes(b"ST"),
                bytes(&[0x83, 1, 0xff]),
            )
        },
        0
    );
    let replacement = create(source.as_bytes());
    assert_eq!(
        unsafe { openiec61850_model_check_engineering(model, replacement) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    unsafe {
        openiec61850_model_destroy(model);
        openiec61850_scl_engineering_destroy(replacement);
    }
}
#[test]
fn graph_model_bad_selection_preserves_handle_and_legacy_has_no_origin() {
    let source = source();
    let graph = create(source.as_bytes());
    let mut model = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, selection(), &raw mut model) },
        0
    );
    let retained = model;
    let bad = OpenIec61850SclEngineeringModelSelection {
        ied: bytes(b"missing"),
        ..selection()
    };
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, bad, &raw mut model) },
        MALFORMED
    );
    assert_eq!(model, retained);
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, selection(), graph.cast()) },
        ARGUMENT
    );
    let input = OpenIec61850ModelInput {
        xml: bytes(source.as_bytes()),
        kind: bytes(b"cid"),
        edition: 21,
        ied: bytes(b"TestIED"),
        access_point: bytes(b"AP1"),
    };
    let mut legacy = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_model_create(input, &raw mut legacy) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_model_check_engineering(legacy, graph) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    unsafe {
        openiec61850_model_destroy(legacy);
        openiec61850_model_destroy(model);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn graph_model_preparation_is_shared_while_each_model_keeps_its_own_values() {
    let graph = create(source().as_bytes());
    assert!(unsafe { &*graph }.prepared_model.get().is_none());
    assert_eq!(
        unsafe { openiec61850_scl_engineering_prepare_model(graph) },
        0
    );
    let prepared = ptr::from_ref(unsafe { &*graph }.prepared_model.get().unwrap());
    let mut first = ptr::null_mut();
    let mut second = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, selection(), &raw mut first) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, selection(), &raw mut second) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_engineering_prepare_model(graph) },
        0
    );
    assert_eq!(
        prepared,
        ptr::from_ref(unsafe { &*graph }.prepared_model.get().unwrap())
    );
    assert_eq!(
        unsafe {
            openiec61850_model_update(
                first,
                bytes(b"TestIEDLD0/LLN0.Mod.stVal"),
                bytes(b"ST"),
                bytes(&[0x83, 1, 0xff]),
            )
        },
        0
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
    assert_eq!(
        unsafe {
            openiec61850_model_read(second, bytes(b"TestIEDLD0/LLN0.Mod.stVal"), bytes(b"ST"))
        },
        0
    );
    assert_eq!(unsafe { &*second }.result, &[0x83, 1, 0]);
    unsafe {
        openiec61850_model_destroy(first);
        openiec61850_model_destroy(second);
    }
}
#[test]
fn graph_preparation_failure_never_publishes_or_replaces_a_model() {
    let source = source().replace("type=\"sps\"", "type=\"missing\"");
    let graph = create(source.as_bytes());
    let mut model = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_engineering_prepare_model(graph) },
        MALFORMED
    );
    assert!(unsafe { &*graph }.prepared_model.get().unwrap().is_err());
    assert_eq!(
        unsafe { openiec61850_scl_engineering_model_create(graph, selection(), &raw mut model) },
        MALFORMED
    );
    assert!(model.is_null());
    assert_eq!(
        unsafe { openiec61850_scl_engineering_prepare_model(graph) },
        MALFORMED
    );
    assert_eq!(
        unsafe { openiec61850_scl_engineering_prepare_model(ptr::null()) },
        ARGUMENT
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
    }
}

#[derive(Default)]
struct Counts {
    accept: usize,
    destroy: usize,
}
unsafe extern "C" fn accept(context: *mut c_void, _: *mut OpenIec61850Transport) -> i32 {
    unsafe { &mut *context.cast::<Counts>() }.accept += 1;
    0
}
unsafe extern "C" fn destroy(context: *mut c_void) {
    unsafe { &mut *context.cast::<Counts>() }.destroy += 1;
}
unsafe extern "C" fn now(_: *mut c_void) -> u64 {
    1
}
unsafe extern "C" fn admit(_: *mut c_void, _: *const u8, _: usize) -> u8 {
    1
}
unsafe extern "C" fn authorize(_: *mut c_void, _: u64, _: u32, _: *const u8, _: usize) -> u8 {
    1
}

#[test]
fn graph_server_transfers_listener_after_validation_and_keeps_origin_after_poll() {
    let graph = create(source().as_bytes());
    let foreign = create(source().as_bytes());
    let mut counts = Counts::default();
    let listener = OpenIec61850Listener {
        context: (&raw mut counts).cast(),
        accept: Some(accept),
        destroy: Some(destroy),
    };
    let clock = OpenIec61850Clock {
        context: ptr::null_mut(),
        now_ms: Some(now),
    };
    let callbacks = OpenIec61850ServerCallbacks {
        context: ptr::null_mut(),
        accept: Some(admit),
        authorize: Some(authorize),
    };
    let mut server = ptr::null_mut();
    let bad = OpenIec61850SclEngineeringModelSelection {
        access_point: bytes(b"missing"),
        ..selection()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_ied_server_create_transport(
                graph,
                bad,
                listener,
                clock,
                1,
                callbacks,
                &raw mut server,
            )
        },
        MALFORMED
    );
    assert!(server.is_null());
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_ied_server_create_transport(
                graph,
                selection(),
                listener,
                clock,
                1,
                callbacks,
                &raw mut server,
            )
        },
        0
    );
    assert_eq!((counts.accept, counts.destroy), (0, 0));
    assert_eq!(
        unsafe { openiec61850_ied_server_check_engineering(server, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_check_engineering(server, foreign) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_server_check_engineering(server, server.cast()) },
        ARGUMENT
    );
    let mut event = 0;
    assert_eq!(
        unsafe { openiec61850_ied_server_poll(server, &raw mut event) },
        0
    );
    assert!(counts.accept > 0);
    assert_eq!(
        unsafe { openiec61850_ied_server_check_engineering(server, graph) },
        0
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_engineering_destroy(foreign);
    }
    assert_eq!(
        unsafe { openiec61850_ied_server_poll(server, &raw mut event) },
        0
    );
    unsafe { openiec61850_ied_server_destroy(server) };
    assert_eq!(counts.destroy, 1);
}
