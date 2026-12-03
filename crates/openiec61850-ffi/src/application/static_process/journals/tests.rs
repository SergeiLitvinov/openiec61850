use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_scl::generator::{GeneratorLimits, Language};
use openiec61850_server::fixed_model::FixedModelLimits;
use std::ptr;
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
pub(in crate::application::static_process) fn row() -> OpenIec61850StaticJournal {
    OpenIec61850StaticJournal {
        reference: span(b"D/events"),
        variable: span(b"application"),
        limits: OpenIec61850StaticJournalLimits {
            retained_entries: 4096,
            entry_octets: 1024 * 1024,
            total_octets: 16 * 1024 * 1024,
            query_entries: 1024,
            pdu_octets: 65536,
            page_entries: 256,
            variables: 256,
            entry_id_octets: 64,
            text_octets: 256,
            data_octets: 16 * 1024 * 1024,
            data_depth: 32,
            data_values: 4096,
            data_value_octets: 1024 * 1024,
            encoding: 1,
        },
    }
}
fn model() -> Box<OpenIec61850Model> {
    Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    })
}
#[test]
fn rollback_retry_owned_strings_and_preserved_history() {
    let mut owned = model();
    let dest = &raw mut *owned;
    let base = row();
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, [base, base].as_ptr(), 2, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    let mut reference = b"D/events".to_vec();
    let copied = OpenIec61850StaticJournal {
        reference: span(&reference),
        ..base
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, &raw const copied, 1, 4096) },
        OPENIEC61850_STATUS_OK
    );
    reference.fill(0);
    drop(reference);
    assert_eq!(
        owned
            .model
            .append_journal(
                "D/events",
                1_700_000_000_000,
                1,
                &openiec61850_mms::data::Data::Integer(7)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, &raw const base, 1, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        owned
            .model
            .append_journal(
                "D/events",
                1_700_000_000_001,
                1,
                &openiec61850_mms::data::Data::Integer(8)
            )
            .unwrap(),
        2
    );
    assert!(
        owned
            .model
            .generate_static_journal_source(Language::Rust, GeneratorLimits::default())
            .unwrap()
            .contains("ContextTagged")
    );
}
#[test]
fn descriptor_aliases_nested_extents_modes_and_limits_reject() {
    let mut owned = model();
    let dest = &raw mut *owned;
    let base = row();
    let alias = OpenIec61850Bytes {
        data: dest.cast(),
        length: 1,
    };
    for bad in [
        OpenIec61850StaticJournal {
            reference: alias,
            ..base
        },
        OpenIec61850StaticJournal {
            variable: alias,
            ..base
        },
        OpenIec61850StaticJournal {
            limits: OpenIec61850StaticJournalLimits {
                encoding: 2,
                ..base.limits
            },
            ..base
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_journals(dest, &raw const bad, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    for rows in [
        ptr::null(),
        dest.cast(),
        (&raw const base).cast::<u8>().wrapping_add(1).cast(),
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_journals(dest, rows, 1, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, ptr::null(), 65, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, &raw const base, 1, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let bad = OpenIec61850StaticJournal {
        limits: OpenIec61850StaticJournalLimits {
            data_depth: 33,
            ..base.limits
        },
        ..base
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, &raw const bad, 1, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_journals(dest, ptr::null(), 0, 4096) },
        OPENIEC61850_STATUS_OK
    );
}
