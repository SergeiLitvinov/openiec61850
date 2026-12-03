use super::*;
use crate::fixed_model::{BranchAccessPolicy, FixedModelLimits, FixedVariable};
use alloc::vec;
fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(
        b"vendor",
        b"model",
        b"revision",
        vec![FixedVariable {
            domain: b"D".to_vec(),
            item: b"LLN0$ST$Pos$stVal".to_vec(),
            encoded_value: vec![0x83, 1, 0xff],
        }],
        FixedModelLimits::default(),
    )
    .unwrap()
}
#[test]
fn deterministic_complete_artifact_has_one_exact_quota() {
    let model = model();
    for language in [Language::Rust, Language::C] {
        let source = model
            .generate_static_model_source(language, GeneratorLimits::default())
            .unwrap();
        assert!(!source.contains("SCL_SOURCE"));
        assert!(!source.contains("from_document"));
        for role in [
            "process",
            "settings",
            "controls",
            "data_sets",
            "reports",
            "deadbands",
            "substitutions",
            "journals",
            "log_controls",
            "tracking",
            "files",
        ] {
            assert!(source.contains(role));
        }
        assert!(source.contains("identity_vendor"));
        assert!(source.contains("identity_model"));
        assert!(source.contains("identity_revision"));
        assert_eq!(
            source,
            model
                .generate_static_model_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .unwrap()
        );
        for max_output_size in [0, 100, source.len() / 2, source.len() - 1] {
            assert!(
                matches!(model.generate_static_model_source(language,GeneratorLimits {max_output_size}),Err(StaticProcessError::OutputLimit(n)) if n==max_output_size)
            );
        }
    }
}
#[test]
fn explicit_experimental_branch_policy_is_preserved_with_exact_quota() {
    let mut model = model();
    for language in [Language::Rust, Language::C] {
        model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
        let source = model
            .generate_static_model_source(language, GeneratorLimits::default())
            .unwrap();
        assert!(source.contains(match language {
            Language::Rust => "BranchAccessPolicy::OrderedStructure;",
            Language::C => "openiec61850_branch_access_policy = 1;",
        }));
        assert_eq!(
            source,
            model
                .generate_static_model_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .unwrap()
        );
        assert!(
            model
                .generate_static_model_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len() - 1
                    }
                )
                .is_err()
        );
        model.set_branch_access_policy(BranchAccessPolicy::Disabled);
    }
}
#[test]
fn c_identity_profile_is_enforced_without_limiting_rust_identity() {
    let model = FixedMmsModel::new_variables(
        &[b'v'; 257],
        b"m",
        b"r",
        vec![],
        FixedModelLimits {
            max_identity_length: 512,
            ..FixedModelLimits::default()
        },
    )
    .unwrap();
    assert!(
        model
            .generate_static_model_source(Language::Rust, GeneratorLimits::default())
            .is_ok()
    );
    assert!(
        model
            .generate_static_model_source(Language::C, GeneratorLimits::default())
            .is_err()
    );
}
