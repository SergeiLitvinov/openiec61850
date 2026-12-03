use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_server::fixed_model::FixedModelLimits;
use std::ptr;
#[test]
fn descriptor_checks_and_duplicate_preserve_copied_limits_and_history() {
    let mut owned = Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    });
    let dest = &raw mut *owned;
    let mut row = OpenIec61850StaticServiceTracking {
        max_records: 1,
        max_object_reference_octets: 64,
        max_query_records: 1,
    };
    for rows in [
        ptr::null(),
        dest.cast(),
        (&raw const row).cast::<u8>().wrapping_add(1).cast(),
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_service_tracking(dest, rows, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_service_tracking(dest, ptr::null(), 2, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_service_tracking(dest, &raw const row, 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_service_tracking(dest, &raw const row, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    row.max_records = 0;
    assert_eq!(
        unsafe { openiec61850_model_apply_static_service_tracking(dest, &raw const row, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    owned.model.dispatch(&[0xa0, 5, 2, 1, 1, 0x82, 0]).unwrap();
    assert_eq!(
        unsafe { openiec61850_model_apply_static_service_tracking(dest, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        owned.model.service_tracking().unwrap().limits().max_records,
        1
    );
    assert_eq!(
        owned
            .model
            .service_tracking()
            .unwrap()
            .latest()
            .unwrap()
            .sequence,
        1
    );
}
