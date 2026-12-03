//! ABI boundary checks; real Ready client ownership and data are covered by native C interop.
use super::*;
use std::{cell::Cell, ffi::c_void};

unsafe extern "C" fn receive(context: *mut c_void, _: *mut u8, _: usize, _: *mut u32) -> isize {
    let reads = unsafe { &*context.cast::<Cell<usize>>() };
    reads.set(reads.get() + 1);
    -1
}
unsafe extern "C" fn accept(
    _: *mut c_void,
    _: u64,
    _: super::super::stream::OpenIec61850SclMulticastDelivery,
    _: *const OpenIec61850Bytes,
    _: usize,
) -> u8 {
    1
}
fn clock() -> OpenIec61850Clock {
    OpenIec61850Clock {
        context: ptr::null_mut(),
        now_ms: None,
    }
}
#[test]
fn empty_group_has_no_io_and_cancelled_turn_preserves_output() {
    let reads = Cell::new(0usize);
    let receiver = OpenIec61850EthernetReceiver {
        context: (&raw const reads).cast_mut().cast(),
        receive: Some(receive),
    };
    let mut limits = OpenIec61850SclMulticastGroupLimits::default();
    assert_eq!(
        unsafe { openiec61850_scl_multicast_group_limits_default(&raw mut limits) },
        0
    );
    let mut g = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_group_create(
                receiver,
                limits,
                clock(),
                ptr::null(),
                &raw mut g,
            )
        },
        0
    );
    let mut info = OpenIec61850SclMulticastGroupInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_multicast_group_info(g, &raw mut info) },
        0
    );
    assert_eq!((info.connections, info.streams, info.inputs), (0, 0, 0));
    let mut turn = OpenIec61850SclMulticastGroupPoll::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_group_poll(
                g,
                5000,
                Some(accept),
                ptr::null_mut(),
                &raw mut turn,
            )
        },
        0
    );
    assert_eq!(reads.get(), 0);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_multicast_group_cancellation(g, token) },
        0
    );
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_request(token) },
        0
    );
    unsafe { crate::application::openiec61850_cancellation_destroy(token) };
    turn.active_streams = 991;
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_group_poll(
                g,
                5000,
                Some(accept),
                ptr::null_mut(),
                &raw mut turn,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(turn.active_streams, 991);
    assert_eq!(reads.get(), 0);
    let mut d = OpenIec61850SclProjectionDiagnostic::default();
    assert_eq!(
        unsafe { openiec61850_scl_multicast_group_diagnostic(g, &raw mut d) },
        0
    );
    assert_eq!(d.reason, 16);
    assert_eq!(
        unsafe { openiec61850_scl_multicast_group_cancellation(g, ptr::null()) },
        0
    );
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_group_poll(
                g,
                5000,
                Some(accept),
                ptr::null_mut(),
                &raw mut turn,
            )
        },
        0
    );
    assert_eq!(reads.get(), 0);
    unsafe { openiec61850_scl_multicast_group_destroy(g) };
}
#[test]
fn invalid_group_limits_preserve_output() {
    let reads = Cell::new(0usize);
    let receiver = OpenIec61850EthernetReceiver {
        context: (&raw const reads).cast_mut().cast(),
        receive: Some(receive),
    };
    let mut limits: OpenIec61850SclMulticastGroupLimits = RustLimits::default().into();
    limits.maximum_connections = 0;
    let sentinel = ptr::dangling_mut();
    let mut out = sentinel;
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_group_create(
                receiver,
                limits,
                clock(),
                ptr::null(),
                &raw mut out,
            )
        },
        ARG
    );
    assert_eq!(out, sentinel);
}
#[test]
fn pending_report_is_independent_and_short_copy_is_atomic() {
    use openiec61850_mms::{
        data::Data,
        variable_access::{
            AccessResult, ObjectName, VariableAccess,
            information_report::{
                InformationReport, InformationReportLimits, encode_information_report,
            },
        },
    };
    let mut bytes = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"events")),
            results: vec![AccessResult::Success(Data::Boolean(true))],
        },
        InformationReportLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let report =
        OwnedInformationReport::decode(&bytes, InformationReportLimits::default()).unwrap();
    let raw = Box::into_raw(Box::new(OpenIec61850SclMulticastPendingReport { report }));
    let mut required = 991;
    let mut buffer = vec![0xa5; bytes.len()];
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_pending_report_bytes(
                raw,
                buffer.as_mut_ptr(),
                0,
                &raw mut required,
            )
        },
        crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(required, bytes.len());
    assert!(buffer.iter().all(|b| *b == 0xa5));
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_pending_report_bytes(
                raw,
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut required,
            )
        },
        0
    );
    assert_eq!(buffer, bytes);
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_pending_report_bytes(
                raw,
                buffer.as_mut_ptr(),
                buffer.len(),
                raw.cast(),
            )
        },
        ARG
    );
    unsafe { openiec61850_scl_multicast_pending_report_destroy(raw) };
}

unsafe extern "C" fn exhausted_clock(_: *mut c_void) -> u64 {
    u64::MAX
}
#[test]
fn exhausted_frame_clock_is_not_reported_as_cancellation() {
    let reads = Cell::new(0usize);
    let rx = OpenIec61850EthernetReceiver {
        context: (&raw const reads).cast_mut().cast(),
        receive: Some(receive),
    };
    let limits = RustLimits::default().into();
    let clock = OpenIec61850Clock {
        context: ptr::null_mut(),
        now_ms: Some(exhausted_clock),
    };
    let sentinel = ptr::dangling_mut();
    let mut out = sentinel;
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_group_create(rx, limits, clock, ptr::null(), &raw mut out)
        },
        crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(out, sentinel);
    assert_eq!(reads.get(), 0);
}
