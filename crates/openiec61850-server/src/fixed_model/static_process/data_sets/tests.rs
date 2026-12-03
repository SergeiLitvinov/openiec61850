use super::*;
use crate::{
    data_set::DataSetMember,
    fixed_model::{FixedModelLimits, FixedVariable},
};
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::AlternateAccess,
};
fn model() -> FixedMmsModel {
    let mut wire = Vec::new();
    encode_data(
        &Data::Array(vec![Data::Integer(1), Data::Integer(2)]),
        &mut wire,
    )
    .unwrap();
    FixedMmsModel::new_variables(
        b"v",
        b"m",
        b"r",
        vec![FixedVariable {
            domain: b"D".to_vec(),
            item: b"LLN0$ST$A$v".to_vec(),
            encoded_value: wire,
        }],
        FixedModelLimits::default(),
    )
    .unwrap()
}
fn definition(name: &[u8], selection: Option<AlternateAccess<'_>>, item: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_define_named_variable_list_request_with_access(
        37,
        &NamedVariableListWithAccess {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: name,
            },
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"D",
                    item_id: item,
                },
                alternate_access: selection,
            }],
        },
        &mut wire,
    )
    .unwrap();
    wire
}
#[test]
fn imports_ordered_selected_members_and_keeps_static_lifetime() {
    let mut model = model();
    let wire = definition(
        b"LLN0$events",
        Some(AlternateAccess::Index(1)),
        b"LLN0$ST$A$v",
    );
    model.apply_static_data_sets(&[&wire], wire.len()).unwrap();
    drop(wire);
    let set = model
        .data_sets
        .resolve(AssociationId(9), "D/LLN0$events")
        .unwrap();
    assert_eq!(set.scope, DataSetScope::Static);
    assert_eq!(
        set.members_with_access().next().unwrap().1,
        Some(AlternateAccess::Index(1))
    );
    model.disconnect(AssociationId(9));
    assert!(
        model
            .data_sets
            .resolve(AssociationId(10), "D/LLN0$events")
            .is_some()
    );
    for language in [Language::Rust, Language::C] {
        let source = model
            .generate_static_data_set_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            source,
            model
                .generate_static_data_set_source(language, GeneratorLimits::default())
                .unwrap()
        );
        assert!(
            model
                .generate_static_data_set_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .is_ok()
        );
        assert!(matches!(
            model.generate_static_data_set_source(
                language,
                GeneratorLimits {
                    max_output_size: source.len() - 1
                }
            ),
            Err(StaticProcessError::OutputLimit(_))
        ));
    }
}
#[test]
fn failed_batches_preserve_existing_and_dynamic_sets_and_reject_bad_selections() {
    let mut model = model();
    model
        .data_sets
        .define_static("D/LLN0$existing".into(), vec!["D/LLN0$ST$A$v".into()])
        .unwrap();
    model
        .data_sets
        .define_dynamic(
            AssociationId(9),
            "$AA/dynamic".into(),
            vec!["D/LLN0$ST$A$v".into()],
        )
        .unwrap();
    let valid = definition(b"LLN0$new", None, b"LLN0$ST$A$v");
    for bad in [
        vec![0xff],
        definition(b"LLN0$bad", Some(AlternateAccess::Index(2)), b"LLN0$ST$A$v"),
        definition(b"LLN0$bad", None, b"missing"),
        valid.clone(),
    ] {
        assert!(
            model
                .apply_static_data_sets(&[&valid, &bad], 1024 * 1024)
                .is_err()
        );
        assert!(
            model
                .data_sets
                .resolve(AssociationId(9), "D/LLN0$new")
                .is_none()
        );
        assert!(
            model
                .data_sets
                .resolve(AssociationId(9), "D/LLN0$existing")
                .is_some()
        );
        assert!(
            model
                .data_sets
                .resolve(AssociationId(9), "$AA/dynamic")
                .is_some()
        );
    }
    assert!(
        model
            .apply_static_data_sets(&[&valid], valid.len() - 1)
            .is_err()
    );
    assert!(model.apply_static_data_sets(&[], 0).is_err());
    let source = model
        .generate_static_data_set_source(Language::Rust, GeneratorLimits::default())
        .unwrap();
    assert_eq!(source.matches("PROCESS_0_dataset:").count(), 1);
    assert!(!source.contains("PROCESS_1_dataset:"));
}
#[test]
fn selected_same_base_members_roundtrip_and_association_names_are_rejected() {
    let mut original = model();
    let selections = [AlternateAccess::Index(0), AlternateAccess::Index(1)];
    original
        .data_sets
        .define_static_with_access(
            "D/LLN0$selected".into(),
            selections
                .iter()
                .map(|access| DataSetMember::new("D/LLN0$ST$A$v".into(), Some(access)).unwrap())
                .collect(),
        )
        .unwrap();
    let set = original
        .data_sets
        .resolve(AssociationId(0), "D/LLN0$selected")
        .unwrap();
    let variables = set
        .members_with_access()
        .map(|(member, access)| VariableSpecification {
            name: object_name_from_reference(member).unwrap(),
            alternate_access: access,
        })
        .collect();
    let mut wire = Vec::new();
    encode_define_named_variable_list_request_with_access(
        0,
        &NamedVariableListWithAccess {
            name: ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"LLN0$selected",
            },
            variables,
        },
        &mut wire,
    )
    .unwrap();
    let mut restored = model();
    restored
        .apply_static_data_sets(&[&wire], 1024 * 1024)
        .unwrap();
    assert_eq!(
        restored
            .data_sets
            .resolve(AssociationId(0), "D/LLN0$selected")
            .unwrap(),
        set
    );
    let mut aa = Vec::new();
    encode_define_named_variable_list_request_with_access(
        0,
        &NamedVariableListWithAccess {
            name: ObjectName::AssociationSpecific(b"dynamic"),
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"D",
                    item_id: b"LLN0$ST$A$v",
                },
                alternate_access: None,
            }],
        },
        &mut aa,
    )
    .unwrap();
    assert!(
        restored
            .apply_static_data_sets(&[&aa], 1024 * 1024)
            .is_err()
    );
}
