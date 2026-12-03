use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_mms::data::Data;
use openiec61850_mms::variable_access::{
    AccessResult, ObjectName, VariableSpecification, type_description::TypeDescription,
};
use openiec61850_server::fixed_model::{FixedModelLimits, FixedVariable};
use std::ptr;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn model() -> Box<OpenIec61850Model> {
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap();
    for item in [b"a", b"b"] {
        model
            .add_variable(
                FixedVariable {
                    domain: b"D".to_vec(),
                    item: item.to_vec(),
                    encoded_value: vec![0x85, 1, 10],
                },
                TypeDescription::Integer(16),
            )
            .unwrap();
    }
    Box::new(OpenIec61850Model {
        origin: None,
        model,
        result: Vec::new(),
    })
}
fn row() -> OpenIec61850StaticSubstitution {
    OpenIec61850StaticSubstitution {
        domain: span(b"D"),
        item: span(b"a"),
        encoded_value: span(&[0x85, 1, 20]),
    }
}
#[test]
fn batch_rollback_retry_ownership_and_duplicate_preservation() {
    let mut owned = model();
    let dest = &raw mut *owned;
    let base = row();
    let bad = OpenIec61850StaticSubstitution {
        item: span(b"b"),
        encoded_value: span(&[0x83, 1, 0xff]),
        ..base
    };
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_substitutions(dest, [base, bad].as_ptr(), 2, 4096)
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    let mut value = vec![0x85, 1, 20];
    let copied = OpenIec61850StaticSubstitution {
        encoded_value: span(&value),
        ..base
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_substitutions(dest, &raw const copied, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    value.fill(0);
    drop(value);
    assert_eq!(
        unsafe { openiec61850_model_apply_static_substitutions(dest, &raw const base, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        owned.model.read_local(&VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"a"
            },
            alternate_access: None
        }),
        AccessResult::Success(Data::Integer(20))
    );
    owned
        .model
        .set_substitution(
            ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"a",
            },
            None,
        )
        .unwrap();
    assert_eq!(
        owned.model.read_local(&VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"a"
            },
            alternate_access: None
        }),
        AccessResult::Success(Data::Integer(10))
    );
}
#[test]
fn nested_aliases_descriptor_extents_and_limits_reject_before_borrow() {
    let mut owned = model();
    let dest = &raw mut *owned;
    let base = row();
    let alias = OpenIec61850Bytes {
        data: dest.cast(),
        length: 1,
    };
    for bad in [
        OpenIec61850StaticSubstitution {
            domain: alias,
            ..base
        },
        OpenIec61850StaticSubstitution {
            item: alias,
            ..base
        },
        OpenIec61850StaticSubstitution {
            encoded_value: alias,
            ..base
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_substitutions(dest, &raw const bad, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    for rows in [
        ptr::null(),
        dest.cast(),
        (&raw const base).cast::<u8>().wrapping_add(1).cast(),
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_substitutions(dest, rows, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_substitutions(dest, ptr::null(), 1025, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_substitutions(dest, &raw const base, 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_substitutions(dest, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
}
