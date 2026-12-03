use super::*;
use crate::fixed_model::{FixedModelLimits, FixedVariable};
use alloc::format;
use alloc::vec;

fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(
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
    .unwrap()
}
fn row(threshold: f64) -> StaticDeadband<'static> {
    StaticDeadband {
        domain: b"D",
        item: b"n",
        threshold,
    }
}
#[test]
fn failed_batch_preserves_values_and_policies_and_allows_retry() {
    let mut model = model();
    let original = model.variables.clone();
    for bad in [
        StaticDeadband {
            item: b"missing",
            ..row(1.0)
        },
        StaticDeadband {
            item: b"b",
            ..row(1.0)
        },
        row(2.0),
    ] {
        assert!(
            model
                .apply_static_deadbands(&[row(1.0), bad], 4096)
                .is_err()
        );
        assert!(model.deadbands.iter().all(Option::is_none));
    }
    model.apply_static_deadbands(&[row(0.25)], 4096).unwrap();
    let policies = model.deadbands.clone();
    assert!(matches!(
        model.apply_static_deadbands(&[row(1.0)], 4096),
        Err(FixedModelError::DuplicateVariable)
    ));
    assert_eq!(model.deadbands, policies);
    for (before, after) in original.iter().zip(&model.variables) {
        assert_eq!(before.encoded_value, after.encoded_value);
    }
}
#[test]
fn thresholds_and_input_limits_are_checked_before_mutation() {
    let mut model = model();
    for threshold in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        assert!(
            model
                .apply_static_deadbands(&[row(threshold)], 4096)
                .is_err()
        );
    }
    for budget in [0, 1, 8 * 1024 * 1024 + 1] {
        assert!(model.apply_static_deadbands(&[row(1.0)], budget).is_err());
    }
    assert!(
        model
            .apply_static_deadbands(&vec![row(1.0); 1025], 8 * 1024 * 1024)
            .is_err()
    );
    assert!(model.deadbands.iter().all(Option::is_none));
    model.apply_static_deadbands(&[row(-0.0)], 4096).unwrap();
    assert_eq!(
        model.deadbands.iter().flatten().next().unwrap().to_bits(),
        (-0.0f64).to_bits()
    );
}
#[test]
fn exact_bits_and_output_quota_cover_zero_subnormals_and_maximum() {
    for threshold in [
        0.0,
        -0.0,
        f64::from_bits(1),
        f64::MIN_POSITIVE,
        0.25,
        f64::MAX,
    ] {
        let mut model = model();
        model
            .apply_static_deadbands(&[row(threshold)], 4096)
            .unwrap();
        let rust = model
            .generate_static_deadband_source(Language::Rust, GeneratorLimits::default())
            .unwrap();
        assert!(rust.contains(&format!("f64::from_bits({}u64)", threshold.to_bits())));
        for language in [Language::Rust, Language::C] {
            let source = model
                .generate_static_deadband_source(language, GeneratorLimits::default())
                .unwrap();
            assert_eq!(
                source,
                model
                    .generate_static_deadband_source(
                        language,
                        GeneratorLimits {
                            max_output_size: source.len()
                        }
                    )
                    .unwrap()
            );
            assert!(matches!(
                model.generate_static_deadband_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len() - 1
                    }
                ),
                Err(StaticProcessError::OutputLimit(_))
            ));
            let unified = model
                .generate_static_model_source(language, GeneratorLimits::default())
                .unwrap();
            assert!(unified.contains("apply_static_deadbands"));
        }
    }
    let empty = model()
        .generate_static_deadband_source(Language::C, GeneratorLimits::default())
        .unwrap();
    assert!(empty.contains("openiec61850_static_deadband_count = 0"));
}

#[test]
fn installed_observers_block_policy_loading_without_mutation() {
    use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
    use openiec61850_scl::{
        model::DocumentKind,
        version::{CompatibilityPolicy, SclEdition},
    };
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
    assert!(!model.reports.is_empty());
    assert!(matches!(
        model.apply_static_deadbands(&[], 4096),
        Err(FixedModelError::AccessDenied)
    ));
    assert!(model.deadbands.iter().all(Option::is_none));
}
