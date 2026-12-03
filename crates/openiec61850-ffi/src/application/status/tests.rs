//! Native boundary: copied VMD status, strict flags/enums/padding and handle alias rejection.
use super::*;
use crate::{OPENIEC61850_STATUS_OK, application::OpenIec61850Model};
use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelLimits};
use std::ptr;
mod callback;

fn model() -> OpenIec61850Model {
    OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(
            b"test",
            b"status",
            b"1",
            vec![],
            FixedModelLimits::default(),
        )
        .unwrap(),
        result: vec![0xaa],
    }
}
fn configuration(detail: &[u8]) -> OpenIec61850VmdStatus {
    OpenIec61850VmdStatus {
        logical: 2,
        physical: 3,
        local_detail: OpenIec61850Bytes {
            data: detail.as_ptr(),
            length: detail.len(),
        },
        unused_bits: 4,
        has_local_detail: 1,
    }
}

#[test]
fn status_abi_copies_detail_and_rejects_bad_inputs_without_changing_state_or_result() {
    let mut model = model();
    let mut detail = [0xa0];
    let config = configuration(&detail);
    assert_eq!(
        unsafe { openiec61850_model_set_vmd_status(&raw mut model, config) },
        OPENIEC61850_STATUS_OK
    );
    detail[0] = 0xf0;
    assert_eq!(detail, [0xf0]);
    let expected = StatusResponse {
        logical: LogicalStatus::LimitedServicesPermitted,
        physical: PhysicalStatus::NeedsCommissioning,
        local_detail: Some(BitString {
            unused_bits: 4,
            bytes: &[0xa0],
        }),
    };
    assert_eq!(model.model.status(), expected);
    let invalid_padding = [1];
    let too_large = [0; 257];
    let alias = (&raw const model).cast::<u8>();
    for invalid in [
        OpenIec61850VmdStatus {
            logical: 4,
            ..config
        },
        OpenIec61850VmdStatus {
            physical: 4,
            ..config
        },
        OpenIec61850VmdStatus {
            has_local_detail: 2,
            ..config
        },
        OpenIec61850VmdStatus {
            has_local_detail: 0,
            ..config
        },
        OpenIec61850VmdStatus {
            unused_bits: 8,
            ..config
        },
        OpenIec61850VmdStatus {
            local_detail: OpenIec61850Bytes {
                data: invalid_padding.as_ptr(),
                length: 1,
            },
            ..config
        },
        OpenIec61850VmdStatus {
            local_detail: OpenIec61850Bytes {
                data: too_large.as_ptr(),
                length: 257,
            },
            ..config
        },
        OpenIec61850VmdStatus {
            local_detail: OpenIec61850Bytes {
                data: alias,
                length: 1,
            },
            ..config
        },
        OpenIec61850VmdStatus {
            local_detail: OpenIec61850Bytes {
                data: ptr::null(),
                length: 1,
            },
            ..config
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_set_vmd_status(&raw mut model, invalid) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(model.model.status(), expected);
        assert_eq!(model.result, [0xaa]);
    }
    assert_eq!(
        unsafe { openiec61850_ied_server_set_vmd_status(ptr::null_mut(), config) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
}

#[test]
fn status_abi_distinguishes_empty_detail_from_absent_detail() {
    let mut model = model();
    let before = StatusResponse {
        logical: LogicalStatus::StateChangesAllowed,
        physical: PhysicalStatus::Operational,
        local_detail: None,
    };
    let cleared = OpenIec61850VmdStatus {
        local_detail: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
        unused_bits: 0,
        has_local_detail: 0,
        ..configuration(&[])
    };
    let empty = OpenIec61850VmdStatus {
        has_local_detail: 1,
        ..cleared
    };
    let invalid_empty = OpenIec61850VmdStatus {
        unused_bits: 1,
        ..empty
    };
    assert_eq!(
        unsafe { openiec61850_model_set_vmd_status(&raw mut model, invalid_empty) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(model.model.status(), before);
    assert_eq!(
        unsafe { openiec61850_model_set_vmd_status(&raw mut model, empty) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        model.model.status().local_detail,
        Some(BitString {
            unused_bits: 0,
            bytes: &[],
        })
    );
    assert_eq!(
        unsafe { openiec61850_model_set_vmd_status(&raw mut model, cleared) },
        OPENIEC61850_STATUS_OK
    );
    assert!(model.model.status().local_detail.is_none());
    assert_eq!(model.result, [0xaa]);
}
