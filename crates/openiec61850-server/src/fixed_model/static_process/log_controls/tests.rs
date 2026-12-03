use super::*;
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use alloc::borrow::ToOwned;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn row() -> StaticLogControl<'static> {
    StaticLogControl {
        domain: b"TestIEDLD0",
        item: b"LLN0$LG$events",
        data_set: "TestIEDLD0/LLN0$events",
        journal: "TestIEDLD0/LLN0$eventsLog",
        period_ms: 250,
        trigger_bits: 0x48,
    }
}
fn source() -> FixedMmsModel {
    let mut model = fixed_model_from_document(
        include_bytes!("../../../../../openiec61850-scl/tests/fixtures/v1/ed2_0.icd"),
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"v",
        b"m",
        b"r",
        SclBuildLimits::default(),
    )
    .unwrap();
    let r = row();
    model
        .add_log_control(
            r.domain,
            r.item,
            r.data_set,
            r.journal,
            r.period_ms,
            r.trigger_bits,
        )
        .unwrap();
    model
}
fn unbound() -> FixedMmsModel {
    let mut m = source();
    m.logs.clear();
    m.reports.clear();
    m.journals[0].tagged = false;
    m
}

#[test]
fn static_log_reason_option_round_trips_separately_from_mms_triggers() {
    for include_reason in [false, true] {
        let mut original = source();
        original.logs[0].include_reason = include_reason;
        let descriptor = original.static_log_seed(&original.logs[0]).unwrap();
        let expected = if include_reason { 0x48 } else { 0x49 };
        assert_eq!(descriptor.trigger_bits, expected);
        let mut restored = unbound();
        restored
            .apply_static_log_controls(&[descriptor], 4096)
            .unwrap();
        assert_eq!(restored.logs[0].include_reason, include_reason);
        let field = &restored.variables[restored.logs[0].fields[7]];
        assert!(
            matches!(decode_data(&field.encoded_value).unwrap(), Data::BitString(bits)
            if bits.bytes == [0x48] && bits.unused_bits == 2)
        );
        for language in [Language::Rust, Language::C] {
            let generated = restored
                .generate_static_log_control_source(language, GeneratorLimits::default())
                .unwrap();
            let last_fields = match language {
                Language::Rust => format!("period_ms: 250, trigger_bits: {expected}"),
                Language::C => format!("250, {expected} }}"),
            };
            assert!(generated.contains(&last_fields));
        }
    }
}

#[test]
fn static_empty_journal_binding_constructs_disabled_control_without_a_hidden_store() {
    let mut model = unbound();
    let field = model
        .position(ObjectName::DomainSpecific {
            domain_id: row().domain,
            item_id: b"LLN0$LG$events$LogRef",
        })
        .unwrap();
    let mut encoded = Vec::new();
    encode_data(&Data::VisibleString(b""), &mut encoded).unwrap();
    model.variables[field].encoded_value = encoded;
    let set_field = model
        .position(ObjectName::DomainSpecific {
            domain_id: row().domain,
            item_id: b"LLN0$LG$events$DatSet",
        })
        .unwrap();
    model.variables[set_field].encoded_value = model.variables[field].encoded_value.clone();
    model.remove_journals(&[row().journal], false).unwrap();
    model
        .apply_static_log_controls(
            &[StaticLogControl {
                journal: "",
                data_set: "",
                ..row()
            }],
            4096,
        )
        .unwrap();
    assert_eq!(model.logs.len(), 1);
    assert!(model.journals.is_empty());
    assert_eq!(model.logs[0].journal, None);
    assert!(model.logs[0].set.is_none());
    for language in [Language::Rust, Language::C] {
        model
            .generate_static_log_control_source(language, GeneratorLimits::default())
            .unwrap();
    }
}
#[test]
fn rollback_retry_preserves_fields_history_and_existing_bindings() {
    let mut model = unbound();
    let physical: Vec<_> = model
        .variables
        .iter()
        .map(|v| v.encoded_value.clone())
        .collect();
    for bad in [
        row(),
        StaticLogControl {
            data_set: "missing",
            ..row()
        },
        StaticLogControl {
            journal: "missing",
            ..row()
        },
        StaticLogControl {
            trigger_bits: 0x80,
            ..row()
        },
    ] {
        assert!(
            model
                .apply_static_log_controls(&[row(), bad], 4096)
                .is_err()
        );
        assert!(model.logs.is_empty());
        assert!(!model.journals[0].tagged);
        assert_eq!(
            physical,
            model
                .variables
                .iter()
                .map(|v| v.encoded_value.clone())
                .collect::<Vec<_>>()
        );
    }
    model.apply_static_log_controls(&[row()], 4096).unwrap();
    model
        .append_journal(row().journal, 1_700_000_000_000, 1, &Data::Integer(9))
        .unwrap();
    assert!(model.apply_static_log_controls(&[row()], 4096).is_err());
    assert_eq!(model.logs.len(), 1);
    assert_eq!(model.journals[0].store.entries().len(), 1);
}
#[test]
fn limits_populated_journal_schema_and_report_observers_reject() {
    let mut model = unbound();
    for budget in [0, 1, 8 * 1024 * 1024 + 1] {
        assert!(model.apply_static_log_controls(&[row()], budget).is_err());
    }
    assert!(
        model
            .apply_static_log_controls(&vec![row(); 65], 65536)
            .is_err()
    );
    let f = model
        .position(ObjectName::DomainSpecific {
            domain_id: row().domain,
            item_id: b"LLN0$LG$events$IntgPd",
        })
        .unwrap();
    model.variable_types[f] = None;
    assert!(model.apply_static_log_controls(&[row()], 4096).is_err());
    let mut model = unbound();
    model
        .append_journal(row().journal, 1_700_000_000_000, 1, &Data::Integer(9))
        .unwrap();
    assert!(model.apply_static_log_controls(&[row()], 4096).is_err());
    assert_eq!(model.journals[0].store.entries().len(), 1);
    assert!(source().apply_static_log_controls(&[], 4096).is_err());
}
#[test]
fn generated_profiles_omit_enable_metadata_history_and_deadlines() {
    let mut model = source();
    for language in [Language::Rust, Language::C] {
        let source = model
            .generate_static_model_source(language, GeneratorLimits::default())
            .unwrap();
        let logsource = model
            .generate_static_log_control_source(language, GeneratorLimits::default())
            .unwrap();
        let paired = model
            .generate_static_log_journal_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            paired,
            model
                .generate_static_log_journal_source(
                    language,
                    GeneratorLimits {
                        max_output_size: paired.len()
                    }
                )
                .unwrap()
        );
        assert!(matches!(
            model.generate_static_log_control_source(
                language,
                GeneratorLimits {
                    max_output_size: logsource.len() - 1
                }
            ),
            Err(StaticProcessError::OutputLimit(_))
        ));
        assert!(
            model
                .generate_static_journal_source(language, GeneratorLimits::default())
                .is_err()
        );
        let fields = model.logs[0].fields;
        model.variables[fields[0]].encoded_value = vec![0x83, 1, 0xff];
        model.variables[fields[5]].encoded_value = vec![0x89, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        model.logs[0].deadline = Some(12345);
        model
            .append_journal(row().journal, 1_700_000_000_000, 1, &Data::Integer(9))
            .unwrap();
        assert_eq!(
            source,
            model
                .generate_static_model_source(language, GeneratorLimits::default())
                .unwrap()
        );
    }
}

#[test]
fn reset_metadata_dependency_is_rejected_before_snapshot_publication() {
    let mut model = unbound();
    model
        .data_sets_mut()
        .define_static(
            "TestIEDLD0/LLN0$metadata".to_owned(),
            vec!["TestIEDLD0/LLN0$LG$events$LogEna".to_owned()],
        )
        .unwrap();
    let fields = model.log_fields(&row()).unwrap();
    let mut encoded = Vec::new();
    encode_data(
        &Data::VisibleString(b"TestIEDLD0/LLN0$metadata"),
        &mut encoded,
    )
    .unwrap();
    model.variables[fields[2]].encoded_value = encoded;
    let row = StaticLogControl {
        data_set: "TestIEDLD0/LLN0$metadata",
        ..row()
    };
    assert!(model.apply_static_log_controls(&[row], 4096).is_err());
    assert!(model.logs.is_empty());
    assert!(!model.journals[0].tagged);
}

#[cfg(not(feature = "std"))]
use alloc::format;
