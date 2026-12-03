use super::*;
use crate::fixed_model::FixedModelLimits;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::data::Data;
fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default()).unwrap()
}
fn row(reference: &str) -> StaticJournal<'_> {
    StaticJournal {
        reference,
        variable: "application",
        storage: LogLimits::default(),
        wire: JournalLimits::default(),
    }
}
#[test]
fn failed_batches_preserve_history_counters_and_allow_retry() {
    let mut model = model();
    model.apply_static_journals(&[row("D/old")], 4096).unwrap();
    assert_eq!(
        model
            .append_journal("D/old", 1_700_000_000_000, 1, &Data::Integer(10))
            .unwrap(),
        1
    );
    let previous: Vec<_> = model.journals[0].store.entries().cloned().collect();
    for bad in [row("invalid"), row("D/new"), row("D/old")] {
        assert!(
            model
                .apply_static_journals(&[row("D/new"), bad], 4096)
                .is_err()
        );
        assert_eq!(model.journals.len(), 1);
        assert_eq!(
            model.journals[0]
                .store
                .entries()
                .cloned()
                .collect::<Vec<_>>(),
            previous
        );
    }
    model.apply_static_journals(&[row("D/new")], 4096).unwrap();
    assert_eq!(model.journals[1].store.entries().len(), 0);
    assert_eq!(
        model
            .append_journal("D/old", 1_700_000_000_001, 2, &Data::Integer(11))
            .unwrap(),
        2
    );
}
#[test]
fn descriptor_field_limits_and_aggregate_capacity_reject_atomically() {
    let mut model = model();
    for budget in [0, 1, 8 * 1024 * 1024 + 1] {
        assert!(model.apply_static_journals(&[row("D/a")], budget).is_err());
    }
    let bad = StaticJournal {
        storage: LogLimits {
            max_entries: 0,
            ..LogLimits::default()
        },
        ..row("D/b")
    };
    assert!(
        model
            .apply_static_journals(&[row("D/a"), bad], 4096)
            .is_err()
    );
    let bad = StaticJournal {
        wire: JournalLimits {
            data: openiec61850_mms::data::DataLimits {
                max_depth: 33,
                ..Default::default()
            },
            ..Default::default()
        },
        ..row("D/b")
    };
    assert!(model.apply_static_journals(&[bad], 4096).is_err());
    assert!(model.journals.is_empty());
    let names: Vec<_> = (0..64).map(|i| format!("D/j{i}")).collect();
    let rows: Vec<_> = names.iter().map(|s| row(s)).collect();
    model.apply_static_journals(&rows, 65536).unwrap();
    assert!(
        model
            .apply_static_journals(&[row("D/overflow")], 4096)
            .is_err()
    );
    assert_eq!(model.journals.len(), 64);
}
#[test]
fn deterministic_configuration_excludes_history_and_preserves_wire_mode() {
    let mut model = model();
    let tagged = StaticJournal {
        wire: JournalLimits {
            encoding: JournalVariableEncoding::ContextTagged,
            ..Default::default()
        },
        ..row("D/a")
    };
    model
        .apply_static_journals(&[row("D/z"), tagged], 4096)
        .unwrap();
    for language in [Language::Rust, Language::C] {
        let source = model
            .generate_static_journal_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            source,
            model
                .generate_static_journal_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .unwrap()
        );
        assert!(matches!(
            model.generate_static_journal_source(
                language,
                GeneratorLimits {
                    max_output_size: source.len() - 1
                }
            ),
            Err(StaticProcessError::OutputLimit(_))
        ));
        model
            .append_journal("D/z", 1_700_000_000_000, 1, &Data::Integer(7))
            .unwrap();
        assert_eq!(
            source,
            model
                .generate_static_journal_source(language, GeneratorLimits::default())
                .unwrap()
        );
        assert!(
            model
                .generate_static_model_source(language, GeneratorLimits::default())
                .unwrap()
                .contains("apply_static_journals")
        );
    }
    model.journals[0].tagged = true;
    assert!(matches!(
        model.generate_static_journal_source(Language::Rust, GeneratorLimits::default()),
        Err(StaticProcessError::UnsupportedConfiguration(
            "log-control journal"
        ))
    ));
}
