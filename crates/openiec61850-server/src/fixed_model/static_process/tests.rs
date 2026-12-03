use super::*;
use crate::scl_model::{SclServerSelection, fixed_model_from_instances};
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::type_description::TypeDescription;
use openiec61850_scl::{
    instance_model,
    model::DocumentKind,
    runtime::RuntimeLimits,
    type_model::TypeModelLimits,
    version::{CompatibilityPolicy, SclEdition},
};

fn scl_model() -> FixedMmsModel {
    let input = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="static"/><IED name="I"><AccessPoint name="A"><Server><LDevice inst="D"><LN0 lnClass="LLN0" inst="" lnType="L"><DOI name="Cfg"><DAI name="f"><Val>1.5</Val></DAI><SDI name="s" ix="1"><DAI name="enabled"><Val>true</Val></DAI></SDI></DOI></LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="L" lnClass="LLN0"><DO name="Cfg" type="D"/></LNodeType><DOType id="D" cdc="INC"><DA name="f" bType="FLOAT32" fc="MX" dchg="true"/><DA name="s" bType="Struct" type="S" count="2" fc="CF" dupd="true"/><DA name="bytes" bType="Octet64" fc="CF"><Val>AA==</Val></DA></DOType><DAType id="S"><BDA name="enabled" bType="BOOLEAN"/><BDA name="level" bType="Enum" type="Level"><Val>low</Val></BDA></DAType><EnumType id="Level"><EnumVal ord="-7">low</EnumVal><EnumVal ord="9">high</EnumVal></EnumType></DataTypeTemplates></SCL>"#;
    let instances = instance_model::generate(
        input,
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        instance_model::InstanceLimits::default(),
    )
    .unwrap();
    fixed_model_from_instances(
        &instances,
        SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        b"v",
        b"m",
        b"r",
        FixedModelLimits::default(),
    )
    .unwrap()
}

#[test]
fn static_seeds_preserve_scl_values_types_named_components_triggers_and_write_flags() {
    let mut original = scl_model();
    original.remote_writable[0] = false;
    let source = original
        .generate_static_process_source(Language::Rust, GeneratorLimits::default())
        .unwrap();
    let types: Vec<Vec<u8>> = (0..original.variables.len())
        .map(|i| {
            let marker = alloc::format!("static PROCESS_{i}_type: &[u8] = &[");
            source
                .split_once(&marker)
                .unwrap()
                .1
                .split_once("];")
                .unwrap()
                .0
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().unwrap())
                .collect()
        })
        .collect();
    let policies: Vec<_> = original
        .trigger_policies
        .iter()
        .map(|policy| {
            let mut out = Vec::new();
            encode_data(policy.as_ref().unwrap(), &mut out).unwrap();
            out
        })
        .collect();
    let rows: Vec<_> = original
        .variables
        .iter()
        .enumerate()
        .map(|(i, v)| StaticProcessVariable {
            domain: &v.domain,
            item: &v.item,
            encoded_value: &v.encoded_value,
            encoded_type: &types[i],
            encoded_triggers: &policies[i],
            remote_writable: original.remote_writable[i],
        })
        .collect();
    let restored = FixedMmsModel::from_static_process_variables(
        b"v",
        b"m",
        b"r",
        &rows,
        FixedModelLimits::default(),
    )
    .unwrap();
    assert_eq!(original.variables, restored.variables);
    assert_eq!(original.variable_types, restored.variable_types);
    assert!(original.enum_rules.iter().any(Option::is_some));
    assert_eq!(original.enum_rules, restored.enum_rules);
    assert_eq!(original.component_schemas, restored.component_schemas);
    assert_eq!(original.trigger_policies, restored.trigger_policies);
    assert_eq!(original.remote_writable, restored.remote_writable);
    for language in [Language::Rust, Language::C] {
        let source = original
            .generate_static_process_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            source,
            restored
                .generate_static_process_source(language, GeneratorLimits::default())
                .unwrap()
        );
        assert!(!source.contains("<SCL"));
        assert!(
            original
                .generate_static_process_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .is_ok()
        );
        assert!(matches!(
            original.generate_static_process_source(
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
fn replacing_a_catalog_with_the_same_integer_width_changes_admitted_ordinals() {
    use crate::scl_model::EnumRule;
    use openiec61850_mms::variable_access::{VariableSpecification, WriteResult};
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap();
    let row = |ordinals, n: u8| {
        let bytes = enum_metadata::encode(
            &TypeDescription::Integer(8),
            Some(&EnumRule::Ordinals(ordinals)),
        )
        .unwrap();
        (
            FixedVariable {
                domain: b"D".to_vec(),
                item: b"LLN0$CF$Cfg$mode".to_vec(),
                encoded_value: vec![0x85, 1, n],
            },
            StaticVariableType::decode(&bytes).unwrap(),
        )
    };
    model
        .add_static_variables(vec![row(vec![1, 7], 1)])
        .unwrap();
    let spec = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"D",
            item_id: b"LLN0$CF$Cfg$mode",
        },
        alternate_access: None,
    };
    assert!(
        model
            .replace_static_variables(vec![row(vec![2, 5], 7)])
            .is_err()
    );
    assert_eq!(
        model.update_local(&spec, &Data::Integer(7)).unwrap(),
        WriteResult::Success
    );
    model
        .replace_static_variables(vec![row(vec![2, 5], 2)])
        .unwrap();
    assert_eq!(
        model.update_local(&spec, &Data::Integer(7)).unwrap(),
        WriteResult::Failure(11)
    );
    assert_eq!(
        model.update_local(&spec, &Data::Integer(5)).unwrap(),
        WriteResult::Success
    );
}

#[test]
fn static_enum_metadata_rejects_truncation_extra_bytes_and_invalid_ordinals() {
    use crate::scl_model::EnumRule;
    let encoded = enum_metadata::encode(
        &TypeDescription::Integer(8),
        Some(&EnumRule::Ordinals(vec![-7, 9])),
    )
    .unwrap();
    for len in 0..encoded.len() {
        assert!(enum_metadata::decode(&encoded[..len]).is_err());
    }
    let mut extra = encoded.clone();
    extra.push(0);
    assert!(enum_metadata::decode(&extra).is_err());
    for invalid in [-8i32, -7, 128] {
        let mut bytes = encoded.clone();
        let last = bytes.len() - 4;
        bytes[last..].copy_from_slice(&invalid.to_be_bytes());
        assert!(enum_metadata::decode(&bytes).is_err());
    }
}

#[test]
fn rejects_bad_seeds_without_altering_input_and_keeps_absent_metadata() {
    let mut value = Vec::new();
    encode_data(&Data::Boolean(true), &mut value).unwrap();
    let base = StaticProcessVariable {
        domain: b"D",
        item: b"x",
        encoded_value: &value,
        encoded_type: &[],
        encoded_triggers: &[],
        remote_writable: true,
    };
    let load = |rows: &[StaticProcessVariable<'_>]| {
        FixedMmsModel::from_static_process_variables(
            b"v",
            b"m",
            b"r",
            rows,
            FixedModelLimits::default(),
        )
    };
    let restored = load(&[base]).unwrap();
    assert_eq!(restored.variable_types, vec![None]);
    assert_eq!(restored.trigger_policies, vec![None]);
    let mut integer_type = Vec::new();
    encode_type(
        &TypeDescription::Integer(16),
        TypeLimits::default(),
        &mut integer_type,
    )
    .unwrap();
    let mut mask = Vec::new();
    encode_data(&Data::Unsigned(1), &mut mask).unwrap();
    let mut wrong_shape = Vec::new();
    encode_data(&Data::Array(vec![Data::Unsigned(64)]), &mut wrong_shape).unwrap();
    for bad in [
        StaticProcessVariable {
            domain: b"",
            ..base
        },
        StaticProcessVariable {
            encoded_value: &[0xff],
            ..base
        },
        StaticProcessVariable {
            encoded_type: &[0xff],
            ..base
        },
        StaticProcessVariable {
            encoded_type: &integer_type,
            ..base
        },
        StaticProcessVariable {
            encoded_triggers: &mask,
            ..base
        },
        StaticProcessVariable {
            encoded_triggers: &wrong_shape,
            ..base
        },
        StaticProcessVariable {
            encoded_triggers: &[0xff],
            ..base
        },
    ] {
        assert!(load(&[bad]).is_err());
    }
    assert!(load(&[base, base]).is_err());
    assert!(
        FixedMmsModel::from_static_process_variables(
            b"v",
            b"m",
            b"r",
            &[base],
            FixedModelLimits {
                max_variables: 0,
                ..FixedModelLimits::default()
            }
        )
        .is_err()
    );
    assert_eq!(decode_data(&value).unwrap(), Data::Boolean(true));
}

#[test]
fn empty_models_emit_portable_tables_and_untyped_named_metadata_is_rejected() {
    let empty = FixedMmsModel::from_static_process_variables(
        b"v",
        b"m",
        b"r",
        &[],
        FixedModelLimits::default(),
    )
    .unwrap();
    assert!(
        empty
            .generate_static_process_source(Language::C, GeneratorLimits::default())
            .unwrap()
            .contains("openiec61850_process_variable_count = 0;")
    );
    assert!(
        empty
            .generate_static_process_source(Language::Rust, GeneratorLimits::default())
            .is_ok()
    );
    let mut named = scl_model();
    named.variable_types[1] = None;
    assert!(matches!(
        named.generate_static_process_source(Language::C, GeneratorLimits::default()),
        Err(StaticProcessError::UnsupportedMetadata)
    ));
}
