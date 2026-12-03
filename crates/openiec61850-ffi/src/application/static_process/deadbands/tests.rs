use super::*;
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_OK, OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_scl::generator::{GeneratorLimits, Language};
use openiec61850_server::fixed_model::{FixedModelLimits, FixedVariable};
use std::ptr;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn model() -> Box<OpenIec61850Model> {
    Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(
            b"v",
            b"m",
            b"r",
            vec![
                FixedVariable {
                    domain: b"D".to_vec(),
                    item: b"n".to_vec(),
                    encoded_value: vec![0x85, 1, 10],
                },
                FixedVariable {
                    domain: b"D".to_vec(),
                    item: b"b".to_vec(),
                    encoded_value: vec![0x83, 1, 0xff],
                },
            ],
            FixedModelLimits::default(),
        )
        .unwrap(),
        result: Vec::new(),
    })
}
fn row() -> OpenIec61850StaticDeadband {
    OpenIec61850StaticDeadband {
        domain: span(b"D"),
        item: span(b"n"),
        threshold: 0.25,
    }
}
#[test]
fn malformed_batch_rolls_back_and_success_owns_policy() {
    let mut owned = model();
    let dest = &raw mut *owned;
    let base = row();
    let bad = OpenIec61850StaticDeadband {
        item: span(b"b"),
        ..base
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_deadbands(dest, [base, bad].as_ptr(), 2, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_deadbands(dest, &raw const base, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    let source = owned
        .model
        .generate_static_deadband_source(Language::Rust, GeneratorLimits::default())
        .unwrap();
    assert!(source.contains(&format!("f64::from_bits({}u64)", 0.25f64.to_bits())));
    assert_eq!(
        unsafe { openiec61850_model_apply_static_deadbands(dest, &raw const base, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        source,
        owned
            .model
            .generate_static_deadband_source(Language::Rust, GeneratorLimits::default())
            .unwrap()
    );
}
#[test]
fn invalid_extents_aliases_and_thresholds_fail_before_borrow() {
    let mut owned = model();
    let dest = &raw mut *owned;
    let base = row();
    for threshold in [f64::NAN, f64::INFINITY, -1.0] {
        let bad = OpenIec61850StaticDeadband { threshold, ..base };
        assert_eq!(
            unsafe { openiec61850_model_apply_static_deadbands(dest, &raw const bad, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    let alias = OpenIec61850Bytes {
        data: dest.cast(),
        length: 1,
    };
    for bad in [
        OpenIec61850StaticDeadband {
            domain: alias,
            ..base
        },
        OpenIec61850StaticDeadband {
            item: alias,
            ..base
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_deadbands(dest, &raw const bad, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    for pointer in [
        ptr::null(),
        dest.cast(),
        (&raw const base).cast::<u8>().wrapping_add(1).cast(),
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_deadbands(dest, pointer, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_deadbands(dest, ptr::null(), 1025, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_deadbands(dest, &raw const base, 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_deadbands(dest, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
}
