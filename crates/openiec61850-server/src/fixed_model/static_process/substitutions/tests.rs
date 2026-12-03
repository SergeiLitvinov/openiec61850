use super::*;
use crate::fixed_model::{FixedModelLimits, FixedVariable, StaticDeadband};
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use alloc::vec;
use openiec61850_mms::variable_access::type_description::TypeDescription;
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn model() -> FixedMmsModel {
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
    model
}
fn row() -> StaticSubstitution<'static> {
    StaticSubstitution {
        domain: b"D",
        item: b"a",
        encoded_value: &[0x85, 1, 20],
    }
}
#[test]
fn failed_batches_preserve_physical_values_and_existing_substitutions() {
    let mut model = model();
    for bad in [
        StaticSubstitution {
            item: b"missing",
            ..row()
        },
        StaticSubstitution {
            encoded_value: &[0x83, 1, 0xff],
            item: b"b",
            ..row()
        },
        StaticSubstitution {
            encoded_value: &[0x85, 2, 1],
            item: b"b",
            ..row()
        },
        row(),
    ] {
        assert!(
            model
                .apply_static_substitutions(&[row(), bad], 4096)
                .is_err()
        );
        assert!(model.substitutions.iter().all(Option::is_none));
        assert!(
            model
                .variables
                .iter()
                .all(|v| v.encoded_value == [0x85, 1, 10])
        );
    }
    model.apply_static_substitutions(&[row()], 4096).unwrap();
    assert_eq!(model.effective_value(0), &[0x85, 1, 20]);
    assert_eq!(model.variables[0].encoded_value, [0x85, 1, 10]);
    let previous = model.substitutions.clone();
    assert!(
        model
            .apply_static_substitutions(
                &[
                    StaticSubstitution {
                        item: b"b",
                        ..row()
                    },
                    row()
                ],
                4096
            )
            .is_err()
    );
    assert_eq!(model.substitutions, previous);
    model
        .set_substitution(
            ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"a",
            },
            None,
        )
        .unwrap();
    assert_eq!(model.effective_value(0), &[0x85, 1, 10]);
}
#[test]
fn quotas_untyped_and_observer_guard_reject_without_publication() {
    let mut model = model();
    for budget in [0, 1, 8 * 1024 * 1024 + 1] {
        assert!(model.apply_static_substitutions(&[row()], budget).is_err());
    }
    assert!(
        model
            .apply_static_substitutions(&vec![row(); 1025], 8 * 1024 * 1024)
            .is_err()
    );
    let huge = vec![0; 65537];
    assert!(
        model
            .apply_static_substitutions(
                &[StaticSubstitution {
                    encoded_value: &huge,
                    ..row()
                }],
                8 * 1024 * 1024
            )
            .is_err()
    );
    model.variable_types[0] = None;
    assert!(model.apply_static_substitutions(&[row()], 4096).is_err());
    assert!(model.substitutions.iter().all(Option::is_none));
    let mut observed = fixed_model_from_document(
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
    assert!(!observed.reports.is_empty());
    assert!(matches!(
        observed.apply_static_substitutions(&[], 4096),
        Err(FixedModelError::AccessDenied)
    ));
}
#[test]
fn ordered_export_exact_quota_roundtrip_and_corrupt_state_checks() {
    let mut source = model();
    let rows = [
        StaticSubstitution {
            item: b"b",
            ..row()
        },
        row(),
    ];
    source.apply_static_substitutions(&rows, 4096).unwrap();
    let mut rebuilt = model();
    rebuilt
        .apply_static_substitutions(&[row(), rows[0]], 4096)
        .unwrap();
    for language in [Language::Rust, Language::C] {
        let text = source
            .generate_static_substitution_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            text,
            rebuilt
                .generate_static_substitution_source(language, GeneratorLimits::default())
                .unwrap()
        );
        assert_eq!(
            text,
            source
                .generate_static_substitution_source(
                    language,
                    GeneratorLimits {
                        max_output_size: text.len()
                    }
                )
                .unwrap()
        );
        assert!(matches!(
            source.generate_static_substitution_source(
                language,
                GeneratorLimits {
                    max_output_size: text.len() - 1
                }
            ),
            Err(StaticProcessError::OutputLimit(_))
        ));
        assert!(
            source
                .generate_static_model_source(language, GeneratorLimits::default())
                .unwrap()
                .contains("apply_static_substitutions")
        );
    }
    source.substitutions[0] = Some(vec![0x83, 1, 0]);
    assert!(
        source
            .generate_static_substitution_source(Language::Rust, GeneratorLimits::default())
            .is_err()
    );
    assert!(
        model()
            .generate_static_substitution_source(Language::C, GeneratorLimits::default())
            .unwrap()
            .contains("substitution_count = 0")
    );
}
#[test]
fn nonnumeric_substitution_cannot_bypass_an_existing_deadband() {
    let mut model = model();
    model
        .add_variable(
            FixedVariable {
                domain: b"D".to_vec(),
                item: b"f".to_vec(),
                encoded_value: vec![0x87, 5, 8, 0, 0, 0, 0],
            },
            TypeDescription::FloatingPoint {
                format_width: 32,
                exponent_width: 8,
            },
        )
        .unwrap();
    model
        .apply_static_deadbands(
            &[StaticDeadband {
                domain: b"D",
                item: b"f",
                threshold: 1.0,
            }],
            4096,
        )
        .unwrap();
    assert!(
        model
            .apply_static_substitutions(
                &[StaticSubstitution {
                    item: b"f",
                    encoded_value: &[0x87, 5, 8, 0x7f, 0x80, 0, 0],
                    ..row()
                }],
                4096
            )
            .is_err()
    );
    assert!(model.substitutions.iter().all(Option::is_none));
}
