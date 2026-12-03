//! ABI pointer/default/profile refusal checks; native integration tests cover positive admission.
use super::*;
#[test]
fn source_profiles_and_cancellation_preserve_output() {
    let sentinel = std::ptr::dangling_mut::<OpenIec61850SclMulticastSource>();
    let mut out = sentinel;
    let empty = OpenIec61850Bytes {
        data: std::ptr::null(),
        length: 0,
    };
    let input = OpenIec61850SclMulticastInput {
        xml: empty,
        kind: empty,
        edition: 22,
        rows: std::ptr::null(),
        row_count: 0,
        selections: std::ptr::null(),
        selection_count: 0,
        endpoint: 0,
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_source_create(input, 1, std::ptr::null(), &raw mut out)
        },
        ARG
    );
    assert_eq!(out, sentinel);
    let input = OpenIec61850SclMulticastInput {
        edition: 21,
        ..input
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_multicast_source_create(input, 99, std::ptr::null(), &raw mut out)
        },
        ARG
    );
    assert_eq!(out, sentinel);
    let mut token = std::ptr::null_mut();
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_request(token) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_multicast_source_create(input, 1, token, &raw mut out) },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(out, sentinel);
    unsafe {
        crate::application::openiec61850_cancellation_destroy(token);
    }
}
#[test]
fn observation_limits_are_explicit_and_checked() {
    let mut limits = OpenIec61850SclMulticastLimits::default();
    assert_eq!(
        unsafe { openiec61850_scl_multicast_limits_default(&raw mut limits) },
        0
    );
    assert!(limits.checked().is_ok());
    limits.max_directory_octets = 0;
    assert_eq!(limits.checked().err(), Some(ARG));
    assert_eq!(
        unsafe { openiec61850_scl_multicast_limits_default(std::ptr::null_mut()) },
        ARG
    );
}
