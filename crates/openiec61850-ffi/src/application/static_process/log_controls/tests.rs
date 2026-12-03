use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_server::fixed_model::FixedModelLimits;
use std::ptr;
fn span(b: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: b.as_ptr(),
        length: b.len(),
    }
}
fn row() -> OpenIec61850StaticLogControl {
    OpenIec61850StaticLogControl {
        domain: span(b"D"),
        item: span(b"LLN0$LG$log"),
        data_set: span(b"D/LLN0$set"),
        journal: span(b"D/events"),
        period_ms: 1,
        trigger_bits: 0x48,
    }
}
#[test]
fn invalid_descriptors_nested_aliases_flags_and_limits_are_atomic() {
    let mut owned = Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    });
    let dest = &raw mut *owned;
    let base = row();
    let alias = OpenIec61850Bytes {
        data: dest.cast(),
        length: 1,
    };
    for bad in [
        OpenIec61850StaticLogControl {
            domain: alias,
            ..base
        },
        OpenIec61850StaticLogControl {
            item: alias,
            ..base
        },
        OpenIec61850StaticLogControl {
            data_set: alias,
            ..base
        },
        OpenIec61850StaticLogControl {
            journal: alias,
            ..base
        },
        OpenIec61850StaticLogControl {
            trigger_bits: 0x80,
            ..base
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_log_controls(dest, &raw const bad, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    for rows in [
        ptr::null(),
        dest.cast(),
        (&raw const base).cast::<u8>().wrapping_add(1).cast(),
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_log_controls(dest, rows, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_log_controls(dest, ptr::null(), 65, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_log_controls(dest, &raw const base, 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_log_controls(dest, &raw const base, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_log_controls(dest, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one typed nine-field fixture verifies binding, copied inputs and retained history"
)]
fn successful_binding_owns_inputs_and_preserves_history_on_duplicate() {
    use openiec61850_mms::{
        BitString,
        data::{Data, encode_data},
        journal::JournalLimits,
        variable_access::{
            AccessResult, ObjectName, VariableSpecification, type_description::TypeDescription as T,
        },
    };
    use openiec61850_server::{
        fixed_model::FixedVariable,
        logging::{LogLimits, LogStore},
    };
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap();
    model
        .add_variable(
            FixedVariable {
                domain: b"D".to_vec(),
                item: b"value".to_vec(),
                encoded_value: vec![0x85, 1, 10],
            },
            T::Integer(16),
        )
        .unwrap();
    model
        .data_sets_mut()
        .define_static("D/LLN0$set".to_owned(), vec!["D/value".to_owned()])
        .unwrap();
    for (suffix, kind, value) in [
        ("LogEna", T::Boolean, Data::Boolean(true)),
        (
            "LogRef",
            T::VisibleString(-129),
            Data::VisibleString(b"D/events"),
        ),
        (
            "DatSet",
            T::VisibleString(-129),
            Data::VisibleString(b"D/LLN0$set"),
        ),
        ("OldEntrTm", T::BinaryTime(true), Data::BinaryTime(&[0; 6])),
        ("NewEntrTm", T::BinaryTime(true), Data::BinaryTime(&[0; 6])),
        ("OldEntr", T::OctetString(8), Data::OctetString(&[0; 8])),
        ("NewEntr", T::OctetString(8), Data::OctetString(&[0; 8])),
        (
            "TrgOps",
            T::BitString(6),
            Data::BitString(BitString {
                unused_bits: 2,
                bytes: &[0x48],
            }),
        ),
        ("IntgPd", T::Unsigned(32), Data::Unsigned(1)),
    ] {
        let mut encoded = Vec::new();
        encode_data(&value, &mut encoded).unwrap();
        model
            .add_variable(
                FixedVariable {
                    domain: b"D".to_vec(),
                    item: format!("LLN0$LG$log${suffix}").into_bytes(),
                    encoded_value: encoded,
                },
                kind,
            )
            .unwrap();
    }
    model
        .add_journal(
            "D/events".to_owned(),
            "D/events".to_owned(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    let mut owned = Box::new(OpenIec61850Model {
        origin: None,
        model,
        result: Vec::new(),
    });
    let dest = &raw mut *owned;
    let mut item = b"LLN0$LG$log".to_vec();
    let input = OpenIec61850StaticLogControl {
        item: span(&item),
        ..row()
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_log_controls(dest, &raw const input, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    item.fill(0);
    drop(item);
    owned
        .model
        .append_journal("D/events", 1_700_000_000_000, 1, &Data::Integer(9))
        .unwrap();
    let duplicate = row();
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_log_controls(dest, &raw const duplicate, 1, 4096)
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        owned
            .model
            .append_journal("D/events", 1_700_000_000_001, 1, &Data::Integer(10))
            .unwrap(),
        2
    );
    assert_eq!(
        owned.model.read_local(&VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"LLN0$LG$log$LogEna"
            },
            alternate_access: None
        }),
        AccessResult::Success(Data::Boolean(false))
    );
}
