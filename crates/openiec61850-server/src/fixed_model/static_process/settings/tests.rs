use super::*;
use crate::fixed_model::{FixedModelLimits, StaticProcessVariable};
use crate::report_control::AssociationId;
use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::{
        AccessResult, ObjectName, VariableSpecification, WriteResult,
        type_description::{TypeDescription, TypeLimits, encode_type},
    },
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn model() -> FixedMmsModel {
    let mut owned = Vec::new();
    for node in ["LLN0", "X"] {
        for (suffix, value, kind) in [
            (
                "SP$SGCB$NumOfSG",
                Data::Unsigned(2),
                TypeDescription::Unsigned(8),
            ),
            (
                "SP$SGCB$ActSG",
                Data::Unsigned(1),
                TypeDescription::Unsigned(8),
            ),
            (
                "SP$SGCB$EditSG",
                Data::Unsigned(0),
                TypeDescription::Unsigned(8),
            ),
            (
                "SP$SGCB$CnfEdit",
                Data::Boolean(false),
                TypeDescription::Boolean,
            ),
            (
                "SP$SGCB$LActTm",
                Data::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
                TypeDescription::UtcTime,
            ),
            (
                "SP$SGCB$ResvTms",
                Data::Unsigned(60),
                TypeDescription::Unsigned(16),
            ),
            ("SG$Cfg$v", Data::Integer(10), TypeDescription::Integer(16)),
            ("SE$Cfg$v", Data::Integer(10), TypeDescription::Integer(16)),
        ] {
            let mut bytes = Vec::new();
            encode_data(&value, &mut bytes).unwrap();
            let schema = if suffix == "SG$Cfg$v" {
                let rule = crate::scl_model::EnumRule::Ordinals(vec![3, 7, 10, 99]);
                super::super::enum_metadata::encode(&kind, Some(&rule)).unwrap()
            } else {
                let mut schema = Vec::new();
                encode_type(&kind, TypeLimits::default(), &mut schema).unwrap();
                schema
            };
            owned.push((format!("{node}${suffix}").into_bytes(), bytes, schema));
        }
    }
    let rows: Vec<_> = owned
        .iter()
        .map(|(item, value, schema)| StaticProcessVariable {
            domain: b"D",
            item,
            encoded_value: value,
            encoded_type: schema,
            encoded_triggers: &[],
            remote_writable: true,
        })
        .collect();
    FixedMmsModel::from_static_process_variables(
        b"v",
        b"m",
        b"r",
        &rows,
        FixedModelLimits::default(),
    )
    .unwrap()
}
fn handlers(count: usize, calls: &Arc<AtomicUsize>) -> Vec<StaticSettingHandler> {
    (0..count)
        .map(|_| {
            let calls = calls.clone();
            Box::new(move |_: u16, _: &[Vec<u8>]| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<(), u16>(())
            }) as StaticSettingHandler
        })
        .collect()
}
fn seed<'a>(
    bindings: &'a [(&'a str, &'a str)],
    groups: &'a [&'a [&'a [u8]]],
) -> StaticSettingGroup<'a> {
    StaticSettingGroup {
        domain: b"D",
        item: b"LLN0$SP$SGCB",
        active_group: 2,
        bindings,
        groups,
        limits: SettingGroupLimits::default(),
    }
}
fn spec(item: &[u8]) -> VariableSpecification<'_> {
    VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"D",
            item_id: item,
        },
        alternate_access: None,
    }
}
#[test]
fn copies_groups_and_defers_application_activation() {
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut first = vec![0x85, 1, 3];
    let mut second = vec![0x85, 1, 7];
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let one = [first.as_slice()];
    let two = [second.as_slice()];
    model
        .apply_static_setting_groups(&[seed(&bindings, &[&one, &two])], handlers(1, &calls), 4096)
        .unwrap();
    first.fill(0);
    second.fill(0);
    drop(first);
    drop(second);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Cfg$v")),
        AccessResult::Success(Data::Integer(7))
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$SP$SGCB$ActSG")),
        AccessResult::Success(Data::Unsigned(2))
    );
    assert_eq!(
        model.write_setting(
            &spec(b"LLN0$SP$SGCB$ActSG"),
            &Data::Unsigned(1),
            AssociationId(1)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let owner = AssociationId(1);
    assert_eq!(
        model.write_setting(&spec(b"LLN0$SP$SGCB$EditSG"), &Data::Unsigned(2), owner),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(
        model.write_setting(&spec(b"LLN0$SE$Cfg$v"), &Data::Integer(8), owner),
        Some(Ok(WriteResult::Failure(11)))
    );
    assert_eq!(
        model.write_setting(&spec(b"LLN0$SE$Cfg$v"), &Data::Integer(10), owner),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Cfg$v")),
        AccessResult::Success(Data::Integer(3))
    );
}
#[test]
fn rollback_preserves_values_and_existing_handlers() {
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let groups: &[&[&[u8]]] = &[&[&[0x85, 1, 3]], &[&[0x85, 1, 7]]];
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let other_bindings = [("D/X$SG$Cfg$v", "D/X$SE$Cfg$v")];
    let good = seed(&bindings, groups);
    let original = StaticSettingGroup {
        item: b"X$SP$SGCB",
        bindings: &other_bindings,
        ..good
    };
    model
        .apply_static_setting_groups(&[original], handlers(1, &calls), 4096)
        .unwrap();
    for bad in [
        good,
        original,
        StaticSettingGroup {
            limits: SettingGroupLimits {
                edit_timeout: 0,
                ..good.limits
            },
            ..good
        },
        StaticSettingGroup {
            groups: &[&[&[0x85, 1, 3]], &[&[0x83, 1, 0xff]]],
            ..good
        },
    ] {
        assert!(
            model
                .apply_static_setting_groups(&[good, bad], handlers(2, &calls), 4096)
                .is_err()
        );
        assert_eq!(model.settings.len(), 1);
        assert_eq!(
            model.read_local(&spec(b"LLN0$SG$Cfg$v")),
            AccessResult::Success(Data::Integer(10))
        );
        assert_eq!(
            model.read_local(&spec(b"X$SG$Cfg$v")),
            AccessResult::Success(Data::Integer(7))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    model
        .apply_static_setting_groups(&[good], handlers(1, &calls), 4096)
        .unwrap();
    assert_eq!(
        model.write_setting(
            &spec(b"X$SP$SGCB$ActSG"),
            &Data::Unsigned(1),
            AssociationId(1)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn rejects_invalid_shape_types_and_budgets() {
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let groups: &[&[&[u8]]] = &[&[&[0x85, 1, 3]], &[&[0x85, 1, 7]]];
    let good = seed(&bindings, groups);
    for bad in [
        StaticSettingGroup {
            active_group: 0,
            ..good
        },
        StaticSettingGroup {
            active_group: 3,
            ..good
        },
        StaticSettingGroup {
            groups: &[],
            ..good
        },
        StaticSettingGroup {
            groups: &[&[]],
            ..good
        },
        StaticSettingGroup {
            groups: &[&[&[0x85, 2, 1]]],
            active_group: 1,
            ..good
        },
    ] {
        assert!(
            model
                .apply_static_setting_groups(&[bad], handlers(1, &calls), 4096)
                .is_err()
        );
    }
    assert!(
        model
            .apply_static_setting_groups(&[good], vec![], 4096)
            .is_err()
    );
    assert!(
        model
            .apply_static_setting_groups(&[good], handlers(1, &calls), 1)
            .is_err()
    );
    assert!(
        model
            .apply_static_setting_groups(&[good; 65], handlers(65, &calls), 4096)
            .is_err()
    );
    let position = model.position(spec(b"LLN0$SP$SGCB$CnfEdit").name).unwrap();
    model.variable_types[position] = None;
    assert!(
        model
            .apply_static_setting_groups(&[good], handlers(1, &calls), 4096)
            .is_err()
    );
    assert!(model.settings.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn accepts_settings_after_observer_snapshots() {
    use crate::fixed_model::StaticReportControl;
    use crate::reporting::{ReportClass, ReportLimits, TriggerOptions};
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    model
        .data_sets_mut()
        .define_static("D/events".into(), vec!["D/LLN0$SG$Cfg$v".into()])
        .unwrap();
    model
        .apply_static_report_controls(
            &[StaticReportControl {
                domain: b"D",
                item: b"LLN0$RP$events",
                report_id: "events",
                data_set: "D/events",
                class: ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
                limits: ReportLimits::default(),
                options: [0, 0],
            }],
            4096,
        )
        .unwrap();
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let groups: &[&[&[u8]]] = &[&[&[0x85, 1, 3]], &[&[0x85, 1, 7]]];
    model
        .apply_static_setting_groups(&[seed(&bindings, groups)], handlers(1, &calls), 4096)
        .unwrap();
    model
        .apply_static_setting_groups(&[], vec![], 4096)
        .unwrap();
    assert_eq!(model.settings.len(), 1);
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Cfg$v")),
        AccessResult::Success(Data::Integer(7))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn exported_settings_are_sorted_bounded_and_exclude_working_edits() {
    use openiec61850_scl::generator::GeneratorLimits;
    let calls = Arc::new(AtomicUsize::new(0));
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let other_bindings = [("D/X$SG$Cfg$v", "D/X$SE$Cfg$v")];
    let groups: &[&[&[u8]]] = &[&[&[0x85, 1, 3]], &[&[0x85, 1, 7]]];
    let row = seed(&bindings, groups);
    let other = StaticSettingGroup {
        item: b"X$SP$SGCB",
        bindings: &other_bindings,
        ..row
    };
    let mut forward = model();
    let mut reverse = model();
    forward
        .apply_static_setting_groups(&[row, other], handlers(2, &calls), 8192)
        .unwrap();
    reverse
        .apply_static_setting_groups(&[other, row], handlers(2, &calls), 8192)
        .unwrap();
    let source = forward
        .generate_static_setting_source(GeneratorLimits::default())
        .unwrap();
    assert_eq!(
        source,
        reverse
            .generate_static_setting_source(GeneratorLimits::default())
            .unwrap()
    );
    assert!(source.contains("active_group: 2"));
    assert!(source.contains("SETTING_0_BINDINGS"));
    assert!(source.contains("(\"D/LLN0$SG$Cfg$v\", \"D/LLN0$SE$Cfg$v\")"));
    assert_eq!(
        forward.write_setting(
            &spec(b"LLN0$SP$SGCB$EditSG"),
            &Data::Unsigned(1),
            AssociationId(1)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(
        forward.write_setting(
            &spec(b"LLN0$SE$Cfg$v"),
            &Data::Integer(99),
            AssociationId(1)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(
        source,
        forward
            .generate_static_setting_source(GeneratorLimits::default())
            .unwrap()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        source,
        forward
            .generate_static_setting_source(GeneratorLimits {
                max_output_size: source.len(),
            })
            .unwrap()
    );
    assert!(matches!(
        forward.generate_static_setting_source(GeneratorLimits {
            max_output_size: source.len() - 1,
        }),
        Err(super::super::StaticProcessError::OutputLimit(_))
    ));
    assert_eq!(
        forward.write_setting(
            &spec(b"LLN0$SP$SGCB$CnfEdit"),
            &Data::Boolean(true),
            AssociationId(1)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_ne!(
        source,
        forward
            .generate_static_setting_source(GeneratorLimits::default())
            .unwrap()
    );
}

#[test]
fn empty_setting_source_is_valid_and_quota_is_enforced() {
    use openiec61850_scl::generator::GeneratorLimits;
    let model = model();
    let source = model
        .generate_static_setting_source(GeneratorLimits::default())
        .unwrap();
    assert!(source.contains("pub static STATIC_SETTINGS: &[StaticSettingGroup<'static>] = &[\n];"));
    assert!(!source.contains("use openiec61850_server::setting_group::SettingGroupLimits"));
    assert!(
        model
            .generate_static_setting_source(GeneratorLimits { max_output_size: 0 })
            .is_err()
    );
}

#[test]
fn c_settings_export_is_deterministic_bounded_and_excludes_edit_state() {
    use openiec61850_scl::generator::GeneratorLimits;
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let groups: &[&[&[u8]]] = &[&[&[0x85, 1, 3]], &[&[0x85, 1, 7]]];
    model
        .apply_static_setting_groups(&[seed(&bindings, groups)], handlers(1, &calls), 8192)
        .unwrap();
    let source = model
        .generate_static_setting_c_source(GeneratorLimits::default())
        .unwrap();
    assert!(source.contains("OpenIec61850StaticSettingGroup"));
    assert!(source.contains("openiec61850_static_setting_count = 1;"));
    assert_eq!(
        source,
        model
            .generate_static_setting_c_source(GeneratorLimits {
                max_output_size: source.len()
            })
            .unwrap()
    );
    assert!(
        model
            .generate_static_setting_c_source(GeneratorLimits {
                max_output_size: source.len() - 1
            })
            .is_err()
    );
    assert_eq!(
        model.write_setting(
            &spec(b"LLN0$SP$SGCB$EditSG"),
            &Data::Unsigned(1),
            AssociationId(1)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(
        source,
        model
            .generate_static_setting_c_source(GeneratorLimits::default())
            .unwrap()
    );
    let empty = FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
        .unwrap();
    assert!(
        empty
            .generate_static_setting_c_source(GeneratorLimits::default())
            .unwrap()
            .contains("openiec61850_static_setting_count = 0;")
    );
    let mut wider = self::model();
    let row = StaticSettingGroup {
        limits: SettingGroupLimits {
            max_value_octets: 2 * 1024 * 1024,
            ..SettingGroupLimits::default()
        },
        ..seed(&bindings, groups)
    };
    wider
        .apply_static_setting_groups(&[row], handlers(1, &calls), 8192)
        .unwrap();
    assert!(
        wider
            .generate_static_setting_source(GeneratorLimits::default())
            .is_ok()
    );
    assert!(
        wider
            .generate_static_setting_c_source(GeneratorLimits::default())
            .is_err()
    );
}

#[test]
fn sgcb_removal_keeps_active_values_readonly_and_never_activates() {
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let first = [0x85, 1, 3];
    let second = [0x85, 1, 7];
    let one = [&first[..]];
    let two = [&second[..]];
    model
        .apply_static_setting_groups(&[seed(&bindings, &[&one, &two])], handlers(1, &calls), 4096)
        .unwrap();
    model
        .remove_setting_groups(&[spec(b"LLN0$SP$SGCB").name])
        .unwrap();
    assert!(model.settings.is_empty());
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Cfg$v")),
        AccessResult::Success(Data::Integer(7))
    );
    assert!(!model.remote_writable[model.position(spec(b"LLN0$SG$Cfg$v").name).unwrap()]);
    assert!(model.position(spec(b"LLN0$SE$Cfg$v").name).is_none());
    assert!(model.position(spec(b"LLN0$SP$SGCB$ActSG").name).is_none());
    assert!(model.position(spec(b"X$SE$Cfg$v").name).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn sgcb_removal_rejects_live_edit_then_discards_expired_private_working_values() {
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let first = [0x85, 1, 3];
    let second = [0x85, 1, 7];
    let one = [&first[..]];
    let two = [&second[..]];
    model
        .apply_static_setting_groups(&[seed(&bindings, &[&one, &two])], handlers(1, &calls), 4096)
        .unwrap();
    assert_eq!(
        model.write_setting(
            &spec(b"LLN0$SP$SGCB$EditSG"),
            &Data::Unsigned(1),
            AssociationId(19)
        ),
        Some(Ok(WriteResult::Success))
    );
    assert_eq!(
        model.write_setting(
            &spec(b"LLN0$SE$Cfg$v"),
            &Data::Integer(99),
            AssociationId(19)
        ),
        Some(Ok(WriteResult::Success))
    );
    let before = model.variables.clone();
    let flags = model.remote_writable.clone();
    assert!(
        model
            .remove_setting_groups(&[spec(b"LLN0$SP$SGCB").name])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(model.remote_writable, flags);
    assert_eq!(
        model.read_setting(&spec(b"LLN0$SE$Cfg$v"), AssociationId(19)),
        Some(AccessResult::Success(Data::Integer(99)))
    );
    model.set_time(60000);
    model
        .remove_setting_groups(&[spec(b"LLN0$SP$SGCB").name])
        .unwrap();
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Cfg$v")),
        AccessResult::Success(Data::Integer(7))
    );
    assert!(model.position(spec(b"LLN0$SE$Cfg$v").name).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn sgcb_removal_preflights_targets_and_private_field_dependencies() {
    let mut model = model();
    let calls = Arc::new(AtomicUsize::new(0));
    let bindings = [("D/LLN0$SG$Cfg$v", "D/LLN0$SE$Cfg$v")];
    let value = [0x85, 1, 7];
    let group = [&value[..]];
    model
        .apply_static_setting_groups(
            &[seed(&bindings, &[&group, &group])],
            handlers(1, &calls),
            4096,
        )
        .unwrap();
    let base = spec(b"LLN0$SP$SGCB").name;
    let before = model.variables.clone();
    let flags = model.remote_writable.clone();
    for names in [vec![base, spec(b"X$SP$SGCB").name], vec![base, base]] {
        assert!(model.remove_setting_groups(&names).is_err());
        assert_eq!(model.variables, before);
        assert_eq!(model.remote_writable, flags);
    }
    model
        .data_sets_mut()
        .define_dynamic(
            AssociationId(91),
            "$AA/private".into(),
            vec!["D/LLN0$SE$Cfg$v".into()],
        )
        .unwrap();
    assert!(model.remove_setting_groups(&[base]).is_err());
    assert_eq!(model.variables, before);
    assert_eq!(model.remote_writable, flags);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
