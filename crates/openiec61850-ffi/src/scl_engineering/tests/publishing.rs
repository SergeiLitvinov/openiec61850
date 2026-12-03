//! Graph/server selection and publisher lifecycle: one graph is not interchangeable with another.
use super::{bytes, create, plans, *};
use crate::*;
use std::ffi::c_void;

unsafe extern "C" fn accept(_: *mut c_void, _: *mut OpenIec61850Transport) -> i32 {
    0
}
unsafe extern "C" fn destroy(_: *mut c_void) {}
unsafe extern "C" fn now(_: *mut c_void) -> u64 {
    1
}
unsafe extern "C" fn admit(_: *mut c_void, _: *const u8, _: usize) -> u8 {
    1
}
unsafe extern "C" fn authorize(_: *mut c_void, _: u64, _: u32, _: *const u8, _: usize) -> u8 {
    1
}
unsafe extern "C" fn acquire(
    _: *mut c_void,
    _: u16,
    _: u64,
    out: *mut u8,
    capacity: usize,
) -> isize {
    if capacity < 8 {
        return -1;
    }
    unsafe {
        out.write_bytes(0, 8);
    }
    8
}
fn server(graph: *const OpenIec61850SclEngineering) -> *mut OpenIec61850IedServer {
    let mut out = ptr::null_mut();
    let selected = OpenIec61850SclEngineeringModelSelection {
        ied: bytes(b"TestIED"),
        access_point: bytes(b"AP1"),
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_ied_server_create_transport(
                graph,
                selected,
                OpenIec61850Listener {
                    context: ptr::null_mut(),
                    accept: Some(accept),
                    destroy: Some(destroy),
                },
                OpenIec61850Clock {
                    context: ptr::null_mut(),
                    now_ms: Some(now),
                },
                1,
                OpenIec61850ServerCallbacks {
                    context: ptr::null_mut(),
                    accept: Some(admit),
                    authorize: Some(authorize),
                },
                &raw mut out,
            )
        },
        0
    );
    out
}
fn config(goose: bool) -> OpenIec61850PublisherConfig {
    OpenIec61850PublisherConfig {
        protocol: if goose { 1 } else { 2 },
        control_index: if goose { 1 } else { 2 },
        source: [2, 0, 0, 0, 0, 1],
        goose_minimum_ms: 1,
        goose_maximum_ms: 100,
        sample_period_ns: 250_000,
        sample_count_wrap: 4000,
        synchronization: 0,
    }
}
fn frame(publisher: *mut OpenIec61850L2Publisher) -> Vec<u8> {
    let mut output = vec![0; 2048];
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_l2_publisher_frame(
                publisher,
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        },
        0
    );
    output.truncate(required);
    output
}
fn lifecycle(publisher: *mut OpenIec61850L2Publisher, server: *mut OpenIec61850IedServer) {
    assert_eq!(
        unsafe { openiec61850_l2_publisher_set_enabled(publisher, server, 2) },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_l2_publisher_set_enabled(publisher, server, 1) },
        0
    );
    assert_eq!(
        unsafe {
            openiec61850_l2_publisher_prepare(
                publisher,
                server,
                250_000,
                Some(acquire),
                ptr::null_mut(),
            )
        },
        0
    );
    let first = frame(publisher);
    assert_ne!(first, [] as [u8; 0]);
    assert_eq!(
        unsafe { openiec61850_l2_publisher_set_enabled(publisher, server, 0) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(frame(publisher), first);
    assert_eq!(
        unsafe {
            openiec61850_l2_publisher_prepare(
                publisher,
                server,
                250_000,
                Some(acquire),
                ptr::null_mut(),
            )
        },
        0
    );
    assert_eq!(frame(publisher), first);
    assert_eq!(unsafe { openiec61850_l2_publisher_commit(publisher, 0) }, 0);
    assert_eq!(
        unsafe {
            openiec61850_l2_publisher_prepare(
                publisher,
                server,
                250_000,
                Some(acquire),
                ptr::null_mut(),
            )
        },
        0
    );
    assert_eq!(frame(publisher), first);
    assert_eq!(unsafe { openiec61850_l2_publisher_commit(publisher, 1) }, 0);
}
#[test]
fn goose_and_sv_publishers_share_origin_and_keep_prepare_discard_commit_after_graph_drop() {
    for goose in [true, false] {
        let source =
            plans::multicast_source(goose).replace(r#"confRev="1""#, r#"confRev="&#x9;+001 ""#);
        let graph = create(source.as_bytes());
        let foreign = create(source.as_bytes());
        let server = server(graph);
        let mut publisher = ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_l2_publisher_create(
                    server,
                    foreign,
                    config(goose),
                    0,
                    &raw mut publisher,
                )
            },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert!(publisher.is_null());
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_l2_publisher_create(
                    server,
                    graph,
                    config(goose),
                    0,
                    &raw mut publisher,
                )
            },
            0
        );
        assert_eq!(
            unsafe { openiec61850_l2_publisher_check_engineering(publisher, graph) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_l2_publisher_check_engineering(publisher, foreign) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            unsafe { openiec61850_l2_publisher_check_engineering(publisher, publisher.cast()) },
            ARGUMENT
        );
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_l2_publisher_create(
                    server,
                    graph,
                    config(goose),
                    0,
                    server.cast(),
                )
            },
            ARGUMENT
        );
        unsafe {
            openiec61850_scl_engineering_destroy(graph);
            openiec61850_scl_engineering_destroy(foreign);
        }
        lifecycle(publisher, server);
        unsafe {
            openiec61850_l2_publisher_destroy(publisher);
            openiec61850_ied_server_destroy(server);
        }
    }
}

#[test]
fn native_dataset_plan_is_detached_and_foreign_graph_is_refused() {
    let source = plans::report_source();
    let graph = create(source.as_bytes());
    let foreign = create(source.as_bytes());
    let selected = OpenIec61850SclEngineeringModelSelection {
        ied: bytes(b"TestIED"),
        access_point: bytes(b"AP1"),
    };
    let mut plan = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_data_set_plan_create(
                graph,
                selected,
                bytes(b"TestIEDLD0/LLN0$events"),
                &raw mut plan,
            )
        },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_data_set_plan_check_engineering(plan, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_data_set_plan_check_engineering(plan, foreign) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let retained = plan;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_data_set_plan_create(
                graph,
                selected,
                bytes(b"missing"),
                &raw mut plan,
            )
        },
        MALFORMED
    );
    assert_eq!(plan, retained);
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_data_set_plan_create(
                graph,
                selected,
                bytes(b"TestIEDLD0/LLN0$events"),
                graph.cast(),
            )
        },
        ARGUMENT
    );
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_engineering_destroy(foreign);
    }
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_data_set_plan_copy(plan, 1, 0, ptr::null_mut(), 0, &raw mut required)
        },
        SMALL
    );
    assert!(required > 0);
    unsafe {
        openiec61850_scl_data_set_plan_destroy(plan);
    }
}

#[test]
fn same_graph_foreign_ied_control_is_refused_before_installation_and_valid_retry_succeeds() {
    let mut source = plans::multicast_source(true);
    let start = source.find("<IED name=").unwrap();
    let end = source[start..].find("</IED>").unwrap() + start + 6;
    let other = source[start..end].replace("name=\"TestIED\"", "name=\"OtherIED\"");
    source.insert_str(end, &other);
    let start = source.find("<ConnectedAP ").unwrap();
    let end = source[start..].find("</ConnectedAP>").unwrap() + start + 14;
    let other = source[start..end].replace("iedName=\"TestIED\"", "iedName=\"OtherIED\"");
    source.insert_str(end, &other);
    let mut cfg = super::config();
    cfg.document_kind = 3;
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                cfg,
                bytes(source.as_bytes()),
                &raw mut graph,
                &raw mut info,
            )
        },
        0
    );
    let server = server(graph);
    let mut publisher = ptr::null_mut();
    let bad = OpenIec61850PublisherConfig {
        control_index: 3,
        ..config(true)
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_l2_publisher_create(
                server,
                graph,
                bad,
                0,
                &raw mut publisher,
            )
        },
        ARGUMENT
    );
    assert!(publisher.is_null());
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_l2_publisher_create(
                server,
                graph,
                config(true),
                0,
                &raw mut publisher,
            )
        },
        0
    );
    unsafe {
        openiec61850_l2_publisher_destroy(publisher);
        openiec61850_ied_server_destroy(server);
        openiec61850_scl_engineering_destroy(graph);
    }
}

#[test]
fn legacy_server_requires_legacy_publisher_and_enable_rejects_another_server() {
    let source = plans::multicast_source(true);
    let graph = create(source.as_bytes());
    let original = server(graph);
    let input = OpenIec61850ModelInput {
        xml: bytes(source.as_bytes()),
        kind: bytes(b"cid"),
        edition: 21,
        ied: bytes(b"TestIED"),
        access_point: bytes(b"AP1"),
    };
    let mut legacy = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_ied_server_create_transport(
                input,
                OpenIec61850Listener {
                    context: ptr::null_mut(),
                    accept: Some(accept),
                    destroy: Some(destroy),
                },
                OpenIec61850Clock {
                    context: ptr::null_mut(),
                    now_ms: Some(now),
                },
                1,
                OpenIec61850ServerCallbacks {
                    context: ptr::null_mut(),
                    accept: Some(admit),
                    authorize: Some(authorize),
                },
                &raw mut legacy,
            )
        },
        0
    );
    let mut publisher = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_l2_publisher_create(
                legacy,
                graph,
                config(true),
                0,
                &raw mut publisher,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert!(publisher.is_null());
    assert_eq!(
        unsafe {
            openiec61850_l2_publisher_create(legacy, input, config(true), 0, &raw mut publisher)
        },
        0
    );
    assert_eq!(
        unsafe { openiec61850_l2_publisher_check_engineering(publisher, graph) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_l2_publisher_set_enabled(publisher, original, 1) },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_l2_publisher_set_enabled(publisher, legacy, 1) },
        0
    );
    unsafe {
        openiec61850_l2_publisher_destroy(publisher);
        openiec61850_ied_server_destroy(legacy);
        openiec61850_ied_server_destroy(original);
        openiec61850_scl_engineering_destroy(graph);
    }
}
