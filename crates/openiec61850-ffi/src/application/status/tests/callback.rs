//! Standalone callback installation, initialized output, copying and explicit removal.
use super::super::{
    openiec61850_ied_server_status_request_handler, openiec61850_model_status_request_handler,
};
use super::*;
use std::ffi::c_void;

static DETAIL: [u8; 256] = [0xa0; 256];

unsafe extern "C" fn derive(
    context: *mut c_void,
    owner: u64,
    extended: u8,
    current: *const OpenIec61850VmdStatus,
    output: *mut OpenIec61850VmdStatus,
) -> i32 {
    assert_eq!(owner, 0);
    assert_eq!(extended, 1);
    let calls = unsafe { &mut *context.cast::<usize>() };
    *calls += 1;
    let initial = unsafe { &*current };
    let output = unsafe { &mut *output };
    assert_eq!(output.logical, initial.logical);
    assert_eq!(initial.logical, 0);
    output.logical = 2;
    output.physical = 3;
    output.has_local_detail = 1;
    output.unused_bits = 4;
    output.local_detail = OpenIec61850Bytes {
        data: DETAIL.as_ptr(),
        length: DETAIL.len(),
    };
    1
}

#[test]
fn native_standalone_handler_replaces_status_and_removal_keeps_last_state() {
    use openiec61850_mms::{BitString, services::encode_status_response};
    use openiec61850_server::report_control::AssociationId;

    let mut model = model();
    let mut calls = 0usize;
    let context = (&raw mut calls).cast::<c_void>();
    assert_eq!(
        unsafe { openiec61850_model_status_request_handler(&raw mut model, Some(derive), context) },
        OPENIEC61850_STATUS_OK
    );
    let mut request = Vec::new();
    let id = 128;
    openiec61850_mms::services::encode_status_request(id, true, &mut request);
    let expected = StatusResponse {
        logical: LogicalStatus::LimitedServicesPermitted,
        physical: PhysicalStatus::NeedsCommissioning,
        local_detail: Some(BitString {
            unused_bits: 4,
            bytes: &DETAIL,
        }),
    };
    let mut encoded = Vec::new();
    encode_status_response(id, expected, &mut encoded).unwrap();
    let refusal = model
        .model
        .dispatch_association_with_response_limit(&request, AssociationId(0), encoded.len() - 1)
        .unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&refusal).unwrap();
    assert_eq!(error.invoke_id, id);
    assert_eq!(error.service_error.error_class.class, 4);
    assert!(model.model.status().local_detail.is_none());
    let response = model
        .model
        .dispatch_association_with_response_limit(&request, AssociationId(0), encoded.len())
        .unwrap();
    assert_eq!(response, encoded);
    let status = openiec61850_mms::services::decode_status_response(&response)
        .unwrap()
        .1;
    assert_eq!(status, expected);
    assert_eq!(calls, 2);
    assert_eq!(model.result, [0xaa]);
    assert_eq!(
        unsafe { openiec61850_model_status_request_handler(&raw mut model, None, ptr::null_mut()) },
        OPENIEC61850_STATUS_OK
    );
    model.model.dispatch(&request).unwrap();
    assert_eq!(calls, 2);
    assert_eq!(
        model.model.status().logical,
        LogicalStatus::LimitedServicesPermitted
    );
    assert_eq!(
        unsafe {
            openiec61850_model_status_request_handler(ptr::null_mut(), Some(derive), context)
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_ied_server_status_request_handler(ptr::null_mut(), Some(derive), context)
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
}
