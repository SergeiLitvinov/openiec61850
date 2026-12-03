//! Engineering replacement contracts; queued for the combined regression pass.
use super::aggregate_authorization::aggregate_model;
use super::process_events::{build, next_report, source};
use super::*;
use crate::logging::{LogLimits, LogStore};
use openiec61850_mms::journal::JournalLimits;
use openiec61850_mms::variable_access::type_description::TypeDescription;
#[allow(
    clippy::needless_pass_by_value,
    reason = "Test helper encodes temporary Data values immediately"
)]
fn declaration(
    domain: &[u8],
    item: &[u8],
    value: Data<'_>,
    kind: TypeDescription,
) -> (FixedVariable, TypeDescription) {
    let mut bytes = Vec::new();
    encode_data(&value, &mut bytes).unwrap();
    (
        FixedVariable {
            domain: domain.to_vec(),
            item: item.to_vec(),
            encoded_value: bytes,
        },
        kind,
    )
}
fn replacement(
    item: &[u8],
    value: Data<'_>,
    kind: TypeDescription,
) -> (FixedVariable, TypeDescription) {
    declaration(b"LD0", item, value, kind)
}
fn selection(item: &[u8]) -> VariableSpecification<'_> {
    VariableSpecification {
        name: super::name(item),
        alternate_access: None,
    }
}
fn snapshot(model: &FixedMmsModel) -> Vec<Vec<u8>> {
    model
        .variables
        .iter()
        .map(|var| var.encoded_value.clone())
        .collect()
}
#[test]
fn same_schema_replacement_preserves_indexes_substitution_policies_and_write_permissions() {
    let mut model = aggregate_model();
    let item = b"MMXU1$ST$Obj$Secret";
    let index = model.position(super::name(item)).unwrap();
    model.set_remote_writable(super::name(item), false).unwrap();
    model.set_deadband(super::name(item), Some(1.0)).unwrap();
    model
        .set_attribute_triggers(
            &selection(item),
            DataAttributeTriggers {
                data_update: true,
                ..DataAttributeTriggers::default()
            },
        )
        .unwrap();
    model
        .set_substitution(super::name(item), Some(&Data::Unsigned(99)))
        .unwrap();
    let policy = model.trigger_policies[index].clone();
    model
        .replace_variables(vec![replacement(
            item,
            Data::Unsigned(7),
            TypeDescription::Unsigned(32),
        )])
        .unwrap();
    assert_eq!(model.position(super::name(item)), Some(index));
    assert_eq!(
        model.read_local(&selection(item)),
        AccessResult::Success(Data::Unsigned(99))
    );
    assert_eq!(model.deadbands[index], Some(1.0));
    assert_eq!(model.trigger_policies[index], policy);
    assert!(!model.remote_writable[index]);
    model.set_substitution(super::name(item), None).unwrap();
    assert_eq!(
        model.read_local(&selection(item)),
        AccessResult::Success(Data::Unsigned(7))
    );
}
#[test]
fn unbound_schema_change_clears_shape_dependent_state_but_preserves_security_policy() {
    let mut model = aggregate_model();
    let item = b"MMXU1$ST$Obj$Secret";
    let index = model.position(super::name(item)).unwrap();
    model.set_remote_writable(super::name(item), false).unwrap();
    model.set_deadband(super::name(item), Some(1.0)).unwrap();
    model
        .set_attribute_triggers(
            &selection(item),
            DataAttributeTriggers {
                data_update: true,
                ..DataAttributeTriggers::default()
            },
        )
        .unwrap();
    model
        .set_substitution(super::name(item), Some(&Data::Unsigned(99)))
        .unwrap();
    model
        .replace_variables(vec![replacement(
            item,
            Data::Boolean(true),
            TypeDescription::Boolean,
        )])
        .unwrap();
    assert_eq!(
        model.read_local(&selection(item)),
        AccessResult::Success(Data::Boolean(true))
    );
    assert_eq!(model.variable_types[index], Some(TypeDescription::Boolean));
    assert!(model.substitutions[index].is_none());
    assert!(model.deadbands[index].is_none());
    assert!(model.trigger_policies[index].is_none());
    assert!(!model.remote_writable[index]);
}
#[test]
fn another_owners_aggregate_binding_rejects_schema_change_before_any_batch_mutation() {
    let mut model = aggregate_model();
    let before = snapshot(&model);
    model
        .data_sets
        .define_dynamic(
            AssociationId(91),
            "$AA/other".into(),
            vec!["LD0/MMXU1$ST$Obj".into()],
        )
        .unwrap();
    assert!(
        model
            .replace_variables(vec![
                replacement(
                    b"MMXU1$ST$Obj$Public",
                    Data::Boolean(true),
                    TypeDescription::Boolean
                ),
                replacement(
                    b"MMXU1$ST$Obj$Secret",
                    Data::Unsigned(7),
                    TypeDescription::Unsigned(64)
                ),
            ])
            .is_err()
    );
    assert_eq!(snapshot(&model), before);
    assert!(
        model
            .data_sets
            .resolve(subject().association, "$AA/other")
            .is_none()
    );
    assert!(
        model
            .data_sets
            .resolve(AssociationId(91), "$AA/other")
            .is_some()
    );
    // The older schema setter cannot bypass dependency admission either.
    assert!(
        model
            .set_variable_type(
                super::name(b"MMXU1$ST$Obj$Secret"),
                TypeDescription::Unsigned(64)
            )
            .is_err()
    );
    let (variable, kind) = replacement(
        b"MMXU1$ST$Obj$Added",
        Data::Boolean(true),
        TypeDescription::Boolean,
    );
    assert!(model.add_variable(variable, kind).is_err());
    assert_eq!(snapshot(&model), before);
    let (variable, kind) = replacement(
        b"MMXU2$ST$Added",
        Data::Boolean(true),
        TypeDescription::Boolean,
    );
    model.add_variable(variable, kind).unwrap();
}
#[test]
fn retained_report_and_log_bindings_protect_types_even_after_registry_replacement() {
    let mut model = build(&source("dchg=\"true\""));
    *model.data_sets_mut() =
        crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits::default()).unwrap();
    let before = snapshot(&model);
    assert!(
        model
            .replace_variables(vec![declaration(
                b"TestIEDLD0",
                b"LLN0$ST$Mod$stVal",
                Data::Unsigned(7),
                TypeDescription::Unsigned(32)
            )])
            .is_err()
    );
    assert_eq!(snapshot(&model), before);
}
#[test]
fn journal_tags_and_late_invalid_or_duplicate_declarations_preserve_the_model() {
    let mut model = aggregate_model();
    let before = snapshot(&model);
    model
        .add_journal(
            "LD0/events".into(),
            "LD0/MMXU1$ST$Obj$Secret".into(),
            LogStore::new(LogLimits::default()).unwrap(),
            JournalLimits::default(),
        )
        .unwrap();
    assert!(
        model
            .replace_variables(vec![replacement(
                b"MMXU1$ST$Obj$Secret",
                Data::Unsigned(7),
                TypeDescription::Unsigned(64)
            )])
            .is_err()
    );
    assert!(
        model
            .replace_variables(vec![
                replacement(
                    b"MMXU1$ST$Obj$Public",
                    Data::Boolean(true),
                    TypeDescription::Boolean
                ),
                replacement(
                    b"MMXU1$ST$Obj$Nested$Secret",
                    Data::Unsigned(7),
                    TypeDescription::Boolean
                ),
            ])
            .is_err()
    );
    assert!(
        model
            .replace_variables(vec![
                replacement(
                    b"MMXU1$ST$Obj$Public",
                    Data::Boolean(true),
                    TypeDescription::Boolean
                ),
                replacement(
                    b"MMXU1$ST$Obj$Public",
                    Data::Boolean(false),
                    TypeDescription::Boolean
                ),
            ])
            .is_err()
    );
    assert_eq!(snapshot(&model), before);
    model.replace_variables(vec![]).unwrap();
    assert_eq!(snapshot(&model), before);
}
#[test]
fn replacement_event_admission_failure_restores_declarations_and_all_event_state() {
    let xml = source("dchg=\"true\"").replace(
        "</DOType>",
        "<DA name=\"extra\" bType=\"INT32U\" fc=\"ST\"><Val>3</Val></DA></DOType>",
    );
    let mut model = build(&xml);
    let extra = ObjectName::DomainSpecific {
        domain_id: b"TestIEDLD0",
        item_id: b"LLN0$ST$Mod$extra",
    };
    let index = model.position(extra).unwrap();
    model.set_deadband(extra, Some(2.0)).unwrap();
    model
        .set_substitution(extra, Some(&Data::Unsigned(9)))
        .unwrap();
    let substitution = model.substitutions[index].clone();
    let before = snapshot(&model);
    model.set_utc_time([0, 0, 0, 0, 0, 0, 0, 0x60]);
    let replacement = || {
        declaration(
            b"TestIEDLD0",
            b"LLN0$ST$Mod$stVal",
            Data::Boolean(true),
            TypeDescription::Boolean,
        )
    };
    assert!(
        model
            .replace_variables(vec![
                declaration(
                    b"TestIEDLD0",
                    b"LLN0$ST$Mod$extra",
                    Data::Boolean(true),
                    TypeDescription::Boolean
                ),
                replacement(),
            ])
            .is_err()
    );
    assert_eq!(snapshot(&model), before);
    assert_eq!(
        model.variable_types[index],
        Some(TypeDescription::Unsigned(32))
    );
    assert_eq!(model.deadbands[index], Some(2.0));
    assert_eq!(model.substitutions[index], substitution);
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model.replace_variables(vec![replacement()]).unwrap();
    assert_eq!(model.journals[0].store.entries().count(), 1);
    assert!(next_report(&mut model).is_some());
}

#[test]
fn removal_preflights_every_target_and_keeps_surviving_policy_columns_aligned() {
    let mut model = aggregate_model();
    let retained = super::name(b"MMXU1$ST$Obj$Nested$Public");
    assert!(model.set_deadband(retained, Some(3.0)).is_err());
    let numeric = super::name(b"MMXU2$ST$Numeric");
    let (variable, kind) = replacement(
        b"MMXU2$ST$Numeric",
        Data::Unsigned(17),
        TypeDescription::Unsigned(32),
    );
    model.add_variable(variable, kind).unwrap();
    model.set_deadband(numeric, Some(3.0)).unwrap();
    model.set_remote_writable(retained, false).unwrap();
    model
        .set_substitution(
            retained,
            Some(&Data::Array(vec![
                Data::Unsigned(9),
                Data::Unsigned(8),
                Data::Unsigned(7),
            ])),
        )
        .unwrap();
    let before = model.variables.clone();
    assert!(
        model
            .remove_variables(&[super::name(b"MMXU1$ST$Obj$Public"), super::name(b"missing")])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert!(model.remove_variables(&[retained, retained]).is_err());
    assert_eq!(model.variables, before);
    model
        .remove_variables(&[
            super::name(b"MMXU1$ST$Obj$Public"),
            super::name(b"MMXU1$ST$Obj$Secret"),
        ])
        .unwrap();
    let index = model.position(retained).unwrap();
    assert_eq!(index, 0);
    assert_eq!(model.deadbands[index], None);
    assert_eq!(model.deadbands[model.position(numeric).unwrap()], Some(3.0));
    assert!(!model.remote_writable[index]);
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: retained,
            alternate_access: None
        }),
        AccessResult::Success(Data::Array(vec![
            Data::Unsigned(9),
            Data::Unsigned(8),
            Data::Unsigned(7)
        ]))
    );
    assert_eq!(model.variables.len(), model.variable_types.len());
    assert_eq!(model.variables.len(), model.component_schemas.len());
    model.remove_variables(&[]).unwrap();
}
#[test]
fn foreign_owned_aggregate_and_retained_service_bindings_prevent_removal() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_dynamic(
            AssociationId(99),
            "$AA/bound".into(),
            vec!["LD0/MMXU1$ST$Obj".into()],
        )
        .unwrap();
    let before = model.variables.clone();
    assert!(
        model
            .remove_variables(&[super::name(b"MMXU1$ST$Obj$Public")])
            .is_err()
    );
    assert_eq!(model.variables, before);
    let mut model = build(&source("dchg=\"true\""));
    *model.data_sets_mut() =
        crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits::default()).unwrap();
    let before = model.variables.clone();
    let name = ObjectName::DomainSpecific {
        domain_id: b"TestIEDLD0",
        item_id: b"LLN0$ST$Mod$stVal",
    };
    assert!(model.remove_variables(&[name]).is_err());
    assert_eq!(model.variables, before);
}
#[test]
fn removal_before_log_fields_remaps_live_log_dispatch() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$kept".into(),
            vec!["LD0/MMXU1$ST$Obj$Nested$Secret".into()],
        )
        .unwrap();
    model
        .add_log_control(b"LD0", b"LLN0$LG$l", "LD0/LLN0$kept", "LD0/events", 0, 0x40)
        .unwrap();
    let before = model.logs[0].fields;
    model
        .remove_variables(&[
            super::name(b"MMXU1$ST$Obj$Public"),
            super::name(b"MMXU1$ST$Obj$Secret"),
        ])
        .unwrap();
    assert_eq!(model.logs[0].fields, before.map(|index| index - 2));
    assert_eq!(
        model
            .write_remote(
                &VariableSpecification {
                    name: super::name(b"LLN0$LG$l$LogEna"),
                    alternate_access: None
                },
                &Data::Boolean(true),
                AssociationId(1)
            )
            .unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: super::name(b"LLN0$LG$l$LogEna"),
            alternate_access: None
        }),
        AccessResult::Success(Data::Boolean(true))
    );
}

#[test]
fn rename_swaps_final_names_without_moving_values_or_policies() {
    let mut model = aggregate_model();
    let public = super::name(b"MMXU1$ST$Obj$Public");
    let secret = super::name(b"MMXU1$ST$Obj$Secret");
    let original_public = model.position(public).unwrap();
    let original_secret = model.position(secret).unwrap();
    model.set_remote_writable(public, false).unwrap();
    model.set_deadband(secret, Some(2.0)).unwrap();
    model
        .rename_variables(&[(public, secret), (secret, public)])
        .unwrap();
    assert_eq!(model.position(secret), Some(original_public));
    assert_eq!(model.position(public), Some(original_secret));
    assert!(!model.remote_writable[original_public]);
    assert_eq!(model.deadbands[original_secret], Some(2.0));
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: secret,
            alternate_access: None
        }),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: public,
            alternate_access: None
        }),
        AccessResult::Success(Data::Unsigned(0xdead_beef))
    );
}
#[test]
fn rename_rejects_final_collisions_dependencies_and_late_invalid_names_atomically() {
    let mut model = aggregate_model();
    let before = model.variables.clone();
    let public = super::name(b"MMXU1$ST$Obj$Public");
    let secret = super::name(b"MMXU1$ST$Obj$Secret");
    for batch in [
        vec![(public, secret)],
        vec![(public, super::name(b"MMXU1$ST$Obj$Nested"))],
        vec![(public, super::name(b"MMXU1$ST$Obj$Secret$hidden"))],
        vec![
            (public, super::name(b"MMXU1$ST$Obj$Renamed")),
            (secret, super::name(b"")),
        ],
        vec![(public, super::name(b"MMXU1$MX$Obj$Public"))],
        vec![(public, public), (public, public)],
    ] {
        assert!(model.rename_variables(&batch).is_err());
        assert_eq!(model.variables, before);
    }
    model
        .data_sets
        .define_dynamic(
            AssociationId(91),
            "$AA/future".into(),
            vec!["LD0/MMXU1$ST$future$Value".into()],
        )
        .unwrap();
    assert!(
        model
            .rename_variables(&[(public, super::name(b"MMXU1$ST$future$Value"))])
            .is_err()
    );
    assert_eq!(model.variables, before);
    model
        .data_sets
        .define_static("LD0/LLN0$bound".into(), vec!["LD0/MMXU1$ST$Obj".into()])
        .unwrap();
    assert!(
        model
            .rename_variables(&[(public, super::name(b"MMXU1$ST$other$Value"))])
            .is_err()
    );
    model.rename_variables(&[(public, public)]).unwrap();
    assert_eq!(model.variables, before);
}
#[test]
fn rename_can_move_an_unbound_declaration_between_domains_with_stable_index() {
    let mut model = aggregate_model();
    let source = super::name(b"MMXU1$ST$Obj$Public");
    let destination = ObjectName::DomainSpecific {
        domain_id: b"LD1",
        item_id: b"GGIO1$ST$Ind$stVal",
    };
    let index = model.position(source).unwrap();
    model.rename_variables(&[(source, destination)]).unwrap();
    assert_eq!(model.position(destination), Some(index));
    assert_eq!(model.position(source), None);
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: destination,
            alternate_access: None
        }),
        AccessResult::Success(Data::Boolean(false))
    );
    model.rename_variables(&[]).unwrap();
}

#[test]
fn data_set_rename_retargets_all_owners_preserving_selections_and_declaration_identity() {
    let mut model = aggregate_model();
    let source = super::name(b"MMXU1$ST$Obj$Nested$Public");
    let destination = ObjectName::DomainSpecific {
        domain_id: b"LD1",
        item_id: b"MMXU1$ST$Samples$Values",
    };
    let access = AlternateAccess::IndexRange {
        low_index: 1,
        number_of_elements: 2,
    };
    let member =
        crate::data_set::DataSetMember::new("LD0/MMXU1$ST$Obj$Nested$Public".into(), Some(&access))
            .unwrap();
    model
        .data_sets
        .define_static_with_access("LD0/LLN0$set".into(), vec![member.clone()])
        .unwrap();
    for owner in [AssociationId(3), AssociationId(4)] {
        model
            .data_sets
            .define_dynamic_with_access(owner, "$AA/set".into(), vec![member.clone()])
            .unwrap();
    }
    let index = model.position(source).unwrap();
    model.set_remote_writable(source, false).unwrap();
    model
        .rename_variables_with_data_sets(&[(source, destination)])
        .unwrap();
    assert_eq!(model.position(destination), Some(index));
    assert!(!model.remote_writable[index]);
    for (reference, owner) in [
        ("LD0/LLN0$set", AssociationId(0)),
        ("$AA/set", AssociationId(3)),
        ("$AA/set", AssociationId(4)),
    ] {
        let set = model.data_sets.resolve(owner, reference).unwrap();
        let (name, selection) = set.members_with_access().next().unwrap();
        assert_eq!(name, "LD1/MMXU1$ST$Samples$Values");
        assert_eq!(selection, Some(access.clone()));
        assert_eq!(
            model.read_local(&VariableSpecification {
                name: destination,
                alternate_access: selection
            }),
            AccessResult::Success(Data::Array(vec![Data::Unsigned(2), Data::Unsigned(3)]))
        );
    }
    assert!(
        model
            .data_sets
            .resolve(AssociationId(5), "$AA/set")
            .is_none()
    );
}
#[test]
fn data_set_rename_swaps_follow_values_without_changing_set_order() {
    let mut model = aggregate_model();
    let a = super::name(b"MMXU1$ST$Obj$Public");
    let b = super::name(b"MMXU1$ST$Obj$Secret");
    model
        .data_sets
        .define_static(
            "LD0/LLN0$set".into(),
            vec![
                "LD0/MMXU1$ST$Obj$Public".into(),
                "LD0/MMXU1$ST$Obj$Secret".into(),
            ],
        )
        .unwrap();
    model
        .rename_variables_with_data_sets(&[(a, b), (b, a)])
        .unwrap();
    let set = model
        .data_sets
        .resolve(AssociationId(1), "LD0/LLN0$set")
        .unwrap();
    assert_eq!(
        set.members,
        vec!["LD0/MMXU1$ST$Obj$Secret", "LD0/MMXU1$ST$Obj$Public"]
    );
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: b,
            alternate_access: None
        }),
        AccessResult::Success(Data::Boolean(false))
    );
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: a,
            alternate_access: None
        }),
        AccessResult::Success(Data::Unsigned(0xdead_beef))
    );
}
#[test]
fn data_set_rename_rejects_aggregate_and_future_destination_bindings_atomically() {
    let mut model = aggregate_model();
    let source = super::name(b"MMXU1$ST$Obj$Public");
    let destination = super::name(b"MMXU1$ST$future$Value");
    model
        .data_sets
        .define_dynamic(
            AssociationId(91),
            "$AA/future".into(),
            vec!["LD0/MMXU1$ST$future$Value".into()],
        )
        .unwrap();
    let before = model.variables.clone();
    let sets: Vec<_> = model.data_sets.definitions().cloned().collect();
    assert!(
        model
            .rename_variables_with_data_sets(&[(source, destination)])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        sets
    );
    model
        .data_sets
        .define_static("LD0/LLN0$aggregate".into(), vec!["LD0/MMXU1$ST$Obj".into()])
        .unwrap();
    let sets: Vec<_> = model.data_sets.definitions().cloned().collect();
    assert!(
        model
            .rename_variables_with_data_sets(&[(source, super::name(b"MMXU1$ST$other$Value"))])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        sets
    );
}

#[test]
fn data_set_rename_rejects_registry_quota_and_retained_report_bindings() {
    let mut model = aggregate_model();
    model.data_sets = crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits {
        max_reference_length: 64,
        ..crate::data_set::DataSetLimits::default()
    })
    .unwrap();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$set".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    let before = model.variables.clone();
    let sets: Vec<_> = model.data_sets.definitions().cloned().collect();
    let item = format!("MMXU1$ST${}$Value", "x".repeat(64));
    assert!(
        model
            .rename_variables_with_data_sets(&[(
                super::name(b"MMXU1$ST$Obj$Public"),
                super::name(item.as_bytes())
            )])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        sets
    );
    let mut model = build(&source("dchg=\"true\""));
    *model.data_sets_mut() =
        crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits::default()).unwrap();
    let before = model.variables.clone();
    let original = ObjectName::DomainSpecific {
        domain_id: b"TestIEDLD0",
        item_id: b"LLN0$ST$Mod$stVal",
    };
    let renamed = ObjectName::DomainSpecific {
        domain_id: b"TestIEDLD0",
        item_id: b"LLN0$ST$Renamed$stVal",
    };
    assert!(
        model
            .rename_variables_with_data_sets(&[(original, renamed)])
            .is_err()
    );
    assert_eq!(model.variables, before);
}

#[test]
fn removal_prunes_all_scopes_and_aggregate_members_preserving_selected_survivors() {
    let mut model = aggregate_model();
    let array = "LD0/MMXU1$ST$Obj$Nested$Public";
    let access = AlternateAccess::Index(1);
    let members = vec![
        crate::data_set::DataSetMember::new("LD0/MMXU1$ST$Obj".into(), None).unwrap(),
        crate::data_set::DataSetMember::new(array.into(), Some(&access)).unwrap(),
        crate::data_set::DataSetMember::new("LD0/MMXU1$ST$Obj$Public".into(), None).unwrap(),
    ];
    model.data_sets = crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits {
        max_total_members: 6,
        ..crate::data_set::DataSetLimits::default()
    })
    .unwrap();
    model
        .data_sets
        .define_static_with_access("LD0/LLN0$set".into(), members.clone())
        .unwrap();
    model
        .data_sets
        .define_dynamic_with_access(AssociationId(91), "$AA/set".into(), members)
        .unwrap();
    let survivor = super::name(b"MMXU1$ST$Obj$Nested$Public");
    model.set_remote_writable(survivor, false).unwrap();
    model
        .remove_variables_with_data_sets(&[super::name(b"MMXU1$ST$Obj$Public")])
        .unwrap();
    for reference in ["LD0/LLN0$set", "$AA/set"] {
        let set = model
            .data_sets
            .resolve(AssociationId(91), reference)
            .unwrap();
        assert_eq!(set.members, vec![array]);
        let (_, selection) = set.members_with_access().next().unwrap();
        assert_eq!(selection, Some(access.clone()));
        assert_eq!(
            model.read_local(&VariableSpecification {
                name: survivor,
                alternate_access: selection
            }),
            AccessResult::Success(Data::Unsigned(2))
        );
    }
    assert!(!model.remote_writable[model.position(survivor).unwrap()]);
    assert!(
        model
            .data_sets
            .resolve(AssociationId(92), "$AA/set")
            .is_none()
    );
    model
        .data_sets
        .define_static(
            "LD0/LLN0$reclaimed".into(),
            vec!["a".into(), "b".into(), "c".into(), "d".into()],
        )
        .unwrap();
}
#[test]
fn removal_retains_empty_set_and_late_invalid_batch_preserves_every_definition() {
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static(
            "LD0/LLN0$set".into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    let before = model.variables.clone();
    let sets: Vec<_> = model.data_sets.definitions().cloned().collect();
    assert!(
        model
            .remove_variables_with_data_sets(&[
                super::name(b"MMXU1$ST$Obj$Public"),
                super::name(b"LLN0$ST$missing")
            ])
            .is_err()
    );
    assert_eq!(model.variables, before);
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        sets
    );
    model
        .remove_variables_with_data_sets(&[super::name(b"MMXU1$ST$Obj$Public")])
        .unwrap();
    let set = model
        .data_sets
        .resolve(AssociationId(1), "LD0/LLN0$set")
        .unwrap();
    assert_eq!(set.members, [] as [std::string::String; 0]);
    assert_eq!(set.members_with_access().count(), 0);
}
#[test]
fn observed_set_identity_blocks_prune_and_retarget_after_registry_snapshot_divergence() {
    let mut model = build(&source("dchg=\"true\""));
    let reference = model.reports[0].bound_data_set().reference.clone();
    let (variable, kind) = declaration(
        b"TestIEDLD0",
        b"LLN0$ST$free$value",
        Data::Boolean(false),
        TypeDescription::Boolean,
    );
    model.add_variable(variable, kind).unwrap();
    *model.data_sets_mut() =
        crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits::default()).unwrap();
    model
        .data_sets
        .define_static(reference, vec!["TestIEDLD0/LLN0$ST$free$value".into()])
        .unwrap();
    let original = ObjectName::DomainSpecific {
        domain_id: b"TestIEDLD0",
        item_id: b"LLN0$ST$free$value",
    };
    let renamed = ObjectName::DomainSpecific {
        domain_id: b"TestIEDLD0",
        item_id: b"LLN0$ST$renamed$value",
    };
    let before = model.variables.clone();
    let sets: Vec<_> = model.data_sets.definitions().cloned().collect();
    assert!(
        model
            .rename_variables_with_data_sets(&[(original, renamed)])
            .is_err()
    );
    assert!(model.remove_variables_with_data_sets(&[original]).is_err());
    assert_eq!(model.variables, before);
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        sets
    );
}

#[test]
fn data_set_definition_removal_uses_exact_scope_and_reclaims_count_member_quotas() {
    use crate::data_set::{DataSetLimits, DataSetRegistry, DataSetScope};
    let mut model = aggregate_model();
    model.data_sets = DataSetRegistry::new(DataSetLimits {
        max_static_data_sets: 1,
        max_dynamic_per_association: 1,
        max_total_members: 3,
        ..DataSetLimits::default()
    })
    .unwrap();
    let reference = "LD0/LLN0$shared";
    let member = "LD0/MMXU1$ST$Obj$Public";
    model
        .data_sets
        .define_static(reference.into(), vec![member.into()])
        .unwrap();
    for owner in [AssociationId(1), AssociationId(2)] {
        model
            .data_sets
            .define_dynamic(owner, reference.into(), vec![member.into()])
            .unwrap();
    }
    let before = model.variables.clone();
    let definitions: Vec<_> = model.data_sets.definitions().cloned().collect();
    assert!(
        model
            .remove_data_sets(&[(
                DataSetScope::AssociationSpecific(AssociationId(3)),
                reference
            )])
            .is_err()
    );
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        definitions
    );
    assert!(
        model
            .remove_data_sets(&[
                (DataSetScope::Static, reference),
                (DataSetScope::Static, "LD0/LLN0$missing")
            ])
            .is_err()
    );
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        definitions
    );
    model
        .remove_data_sets(&[
            (DataSetScope::Static, reference),
            (
                DataSetScope::AssociationSpecific(AssociationId(1)),
                reference,
            ),
        ])
        .unwrap();
    assert!(
        model
            .data_sets
            .resolve(AssociationId(1), reference)
            .is_none()
    );
    assert!(
        model
            .data_sets
            .resolve(AssociationId(2), reference)
            .is_some()
    );
    model
        .data_sets
        .define_static(
            "LD0/LLN0$new".into(),
            vec![member.into(), "LD0/MMXU1$ST$Obj$Secret".into()],
        )
        .unwrap();
    model
        .data_sets
        .define_dynamic(AssociationId(1), reference.into(), vec![])
        .unwrap();
    assert_eq!(model.variables, before);
}
#[test]
fn duplicate_data_set_removal_rejects_whole_batch_and_keeps_empty_keys() {
    use crate::data_set::DataSetScope;
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static("LD0/LLN0$empty".into(), vec![])
        .unwrap();
    assert!(
        model
            .remove_data_sets(&[
                (DataSetScope::Static, "LD0/LLN0$empty"),
                (DataSetScope::Static, "LD0/LLN0$empty")
            ])
            .is_err()
    );
    assert!(
        model
            .data_sets
            .resolve(AssociationId(0), "LD0/LLN0$empty")
            .is_some()
    );
    model
        .remove_data_sets(&[(DataSetScope::Static, "LD0/LLN0$empty")])
        .unwrap();
    assert!(
        model
            .data_sets
            .resolve(AssociationId(0), "LD0/LLN0$empty")
            .is_none()
    );
}

fn encoded_set(item: &[u8], members: Vec<VariableSpecification<'_>>) -> Vec<u8> {
    use openiec61850_mms::variable_access::{
        NamedVariableListWithAccess, encode_define_named_variable_list_request_with_access,
    };
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request_with_access(
        91,
        &NamedVariableListWithAccess {
            name: super::name(item),
            variables: members,
        },
        &mut encoded,
    )
    .unwrap();
    encoded
}
#[test]
fn data_set_replacement_admits_final_quota_and_keeps_other_owner_and_values() {
    use crate::data_set::{DataSetLimits, DataSetRegistry, DataSetScope};
    let mut model = aggregate_model();
    model.data_sets = DataSetRegistry::new(DataSetLimits {
        max_total_members: 4,
        ..DataSetLimits::default()
    })
    .unwrap();
    let public = "LD0/MMXU1$ST$Obj$Public";
    let secret = "LD0/MMXU1$ST$Obj$Secret";
    model
        .data_sets
        .define_static("LD0/LLN0$a".into(), vec![public.into()])
        .unwrap();
    model
        .data_sets
        .define_static("LD0/LLN0$b".into(), vec![public.into(), secret.into()])
        .unwrap();
    model
        .data_sets
        .define_dynamic(AssociationId(9), "LD0/LLN0$a".into(), vec![secret.into()])
        .unwrap();
    let values = snapshot(&model);
    let a = encoded_set(
        b"LLN0$a",
        vec![
            selection(b"MMXU1$ST$Obj$Public"),
            selection(b"MMXU1$ST$Obj$Secret"),
        ],
    );
    let b = encoded_set(b"LLN0$b", vec![selection(b"MMXU1$ST$Obj$Secret")]);
    model
        .replace_data_sets(
            &[(DataSetScope::Static, &a), (DataSetScope::Static, &b)],
            8192,
        )
        .unwrap();
    assert_eq!(
        model
            .data_sets
            .resolve(AssociationId(0), "LD0/LLN0$a")
            .unwrap()
            .members
            .len(),
        2
    );
    assert_eq!(
        model
            .data_sets
            .resolve(AssociationId(0), "LD0/LLN0$b")
            .unwrap()
            .members
            .len(),
        1
    );
    assert_eq!(
        model
            .data_sets
            .resolve(AssociationId(9), "LD0/LLN0$a")
            .unwrap()
            .members[0],
        secret
    );
    assert_eq!(snapshot(&model), values);
}
#[test]
fn data_set_replacement_preserves_selections_and_rejects_late_invalid_members_atomically() {
    use crate::data_set::DataSetScope;
    let mut model = aggregate_model();
    for reference in ["LD0/LLN0$a", "LD0/LLN0$b"] {
        model
            .data_sets
            .define_static(reference.into(), vec![])
            .unwrap();
    }
    let selected = |index| VariableSpecification {
        name: super::name(b"MMXU1$ST$Obj$Nested$Public"),
        alternate_access: Some(AlternateAccess::Index(index)),
    };
    let valid = encoded_set(b"LLN0$a", vec![selected(2), selected(0)]);
    let invalid = encoded_set(b"LLN0$b", vec![selected(3)]);
    let before: Vec<_> = model.data_sets.definitions().cloned().collect();
    for rows in [
        vec![
            (DataSetScope::Static, valid.as_slice()),
            (DataSetScope::Static, invalid.as_slice()),
        ],
        vec![
            (DataSetScope::Static, valid.as_slice()),
            (DataSetScope::Static, valid.as_slice()),
        ],
        vec![(
            DataSetScope::AssociationSpecific(AssociationId(99)),
            valid.as_slice(),
        )],
        vec![
            (DataSetScope::Static, valid.as_slice()),
            (DataSetScope::Static, &[0xff][..]),
        ],
    ] {
        assert!(model.replace_data_sets(&rows, 8192).is_err());
        assert_eq!(
            model.data_sets.definitions().cloned().collect::<Vec<_>>(),
            before
        );
    }
    assert!(
        model
            .replace_data_sets(&[(DataSetScope::Static, &valid)], valid.len() - 1)
            .is_err()
    );
    model
        .replace_data_sets(&[(DataSetScope::Static, &valid)], 8192)
        .unwrap();
    let actual = model
        .data_sets
        .resolve(AssociationId(0), "LD0/LLN0$a")
        .unwrap();
    let expected = vec![
        crate::data_set::DataSetMember::new(
            "LD0/MMXU1$ST$Obj$Nested$Public".into(),
            Some(&AlternateAccess::Index(2)),
        )
        .unwrap(),
        crate::data_set::DataSetMember::new(
            "LD0/MMXU1$ST$Obj$Nested$Public".into(),
            Some(&AlternateAccess::Index(0)),
        )
        .unwrap(),
    ];
    assert_eq!(
        actual
            .members_with_access()
            .map(|(reference, access)| crate::data_set::DataSetMember::new(
                reference.into(),
                access.as_ref()
            )
            .unwrap())
            .collect::<Vec<_>>(),
        expected
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One live report fixture verifies revision, scope and reservation across retries"
)]
fn observed_data_set_replacement_allows_identical_definition_only() {
    use crate::data_set::DataSetScope;
    let mut model = aggregate_model();
    model
        .data_sets
        .define_static("LD0/LLN0$a".into(), vec!["LD0/MMXU1$ST$Obj$Public".into()])
        .unwrap();
    model
        .add_report_control(
            b"LD0",
            b"LLN0$RP$r",
            crate::reporting::ReportConfig {
                report_id: "LD0/LLN0$RP$r".into(),
                data_set: "LD0/LLN0$a".into(),
                class: crate::reporting::ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: crate::reporting::TriggerOptions::all(),
            },
            crate::reporting::ReportLimits::default(),
        )
        .unwrap();
    let retained = model.reports[0].bound_data_set().clone();
    let item = b"LLN0$a";
    assert!(matches!(
        model.rename_data_sets(&[(DataSetScope::Static, "LD0/LLN0$a", "LD0/LLN0$b")]),
        Err(FixedModelError::AccessDenied)
    ));
    let same = encoded_set(item, vec![selection(b"MMXU1$ST$Obj$Public")]);
    model
        .replace_data_sets(&[(DataSetScope::Static, &same)], 8192)
        .unwrap();
    let different = encoded_set(item, vec![]);
    let before: Vec<_> = model.data_sets.definitions().cloned().collect();
    assert!(
        model
            .replace_data_sets(&[(DataSetScope::Static, &different)], 8192)
            .is_err()
    );
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        before
    );
    assert_eq!(model.reports[0].bound_data_set(), &retained);
    let different = encoded_set(item, vec![selection(b"MMXU1$ST$Obj$Nested$Public")]);
    let owner = AssociationId(9);
    model
        .data_sets
        .define_dynamic(owner, "LD0/LLN0$a".into(), vec![])
        .unwrap();
    model
        .replace_data_sets_with_observers(
            &[(DataSetScope::AssociationSpecific(owner), &different)],
            8192,
            false,
        )
        .unwrap();
    model
        .replace_data_sets_with_observers(&[], 8192, true)
        .unwrap();
    assert_eq!(model.reports[0].bound_data_set(), &retained);
    assert_eq!(model.reports[0].static_seed().configuration_revision, 1);
    let reserve = |model: &mut FixedMmsModel, enabled| {
        let mut request = Vec::new();
        openiec61850_mms::variable_access::encode_write_request(
            1,
            &openiec61850_mms::variable_access::WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"LLN0$RP$r$Resv",
                }]),
                values: vec![Data::Boolean(enabled)],
            },
            &mut request,
        )
        .unwrap();
        let reply = model.dispatch_association(&request, owner).unwrap();
        assert_eq!(
            openiec61850_mms::variable_access::decode_write_response(&reply)
                .unwrap()
                .1,
            [WriteResult::Success]
        );
    };
    reserve(&mut model, true);
    assert!(matches!(
        model.replace_data_sets_with_observers(&[(DataSetScope::Static, &different)], 8192, true),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(
        model.data_sets.static_definition("LD0/LLN0$a"),
        Some(&retained)
    );
    assert_eq!(model.reports[0].static_seed().configuration_revision, 1);
    reserve(&mut model, false);
    // A newly introduced reader of ConfRev also depends on this rebind. Check
    // the prospective owner-specific definition before publishing either row.
    let metadata = encoded_set(item, vec![selection(b"LLN0$RP$r$ConfRev")]);
    let dynamic_before = model
        .data_sets
        .scoped_definition(DataSetScope::AssociationSpecific(owner), "LD0/LLN0$a")
        .cloned();
    assert!(matches!(
        model.replace_data_sets_with_observers(
            &[
                (DataSetScope::Static, &different),
                (DataSetScope::AssociationSpecific(owner), &metadata)
            ],
            8192,
            false,
        ),
        Err(FixedModelError::InvalidComponentSchema)
    ));
    assert_eq!(
        model
            .data_sets
            .scoped_definition(DataSetScope::AssociationSpecific(owner), "LD0/LLN0$a"),
        dynamic_before.as_ref()
    );
    assert_eq!(model.reports[0].bound_data_set(), &retained);
    assert_eq!(model.reports[0].static_seed().configuration_revision, 1);
    model
        .replace_data_sets_with_observers(&[(DataSetScope::Static, &different)], 8192, false)
        .unwrap();
    assert_eq!(
        model.reports[0].bound_data_set(),
        model.data_sets.static_definition("LD0/LLN0$a").unwrap()
    );
    assert_ne!(model.reports[0].bound_data_set(), &retained);
    assert_eq!(model.reports[0].static_seed().configuration_revision, 2);
    model
        .replace_data_sets_with_observers(&[(DataSetScope::Static, &different)], 8192, false)
        .unwrap();
    assert_eq!(model.reports[0].static_seed().configuration_revision, 2);
}

#[test]
fn multi_set_replacement_preserves_all_bindings_on_late_log_refusal() {
    use crate::data_set::DataSetScope;
    let mut model = aggregate_model();
    let mut bindings = Vec::new();
    for (set, item, member, log, journal) in [
        (
            "LD0/LLN0$a",
            b"LLN0$a",
            "LD0/MMXU1$ST$Obj$Public",
            b"LLN0$LG$a",
            "LD0/LLN0$journalA",
        ),
        (
            "LD0/LLN0$b",
            b"LLN0$b",
            "LD0/MMXU1$ST$Obj$Secret",
            b"LLN0$LG$b",
            "LD0/LLN0$journalB",
        ),
    ] {
        model
            .data_sets
            .define_static(set.into(), vec![member.into()])
            .unwrap();
        model
            .add_log_control(b"LD0", log, set, journal, 100, 0x40)
            .unwrap();
        bindings.push((
            set,
            encoded_set(item, vec![selection(b"MMXU1$ST$Obj$Nested$Public")]),
        ));
    }
    let definitions: Vec<_> = bindings
        .iter()
        .map(|(_, bytes)| (DataSetScope::Static, bytes.as_slice()))
        .collect();
    let before: Vec<_> = model.data_sets.definitions().cloned().collect();
    let enabled = model.logs[1].fields[0];
    model.variables[enabled].encoded_value = vec![0x83, 1, 0xff];
    assert!(matches!(
        model.replace_data_sets_with_observers(&definitions, 8192, false),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(
        model.data_sets.definitions().cloned().collect::<Vec<_>>(),
        before
    );
    for (log, original) in model.logs.iter().zip(&before) {
        assert_eq!(log.set.as_ref(), Some(original));
    }
    model.variables[enabled].encoded_value = vec![0x83, 1, 0];
    model
        .replace_data_sets_with_observers(&definitions, 8192, false)
        .unwrap();
    for (index, (reference, _)) in bindings.iter().enumerate() {
        assert_ne!(model.logs[index].set.as_ref(), Some(&before[index]));
        assert_eq!(
            model.logs[index].set.as_ref(),
            model.data_sets.static_definition(reference)
        );
        assert_eq!(model.logs[index].journal, Some(index));
    }
}

#[test]
fn data_set_rename_swaps_keys_without_changing_members_or_owner() {
    use crate::data_set::{DataSetMember, DataSetScope};

    let mut model = aggregate_model();
    let a = "LD0/LLN0$a";
    let b = "LD0/LLN0$b";
    let moved = "LD1/LLN0$moved";
    let owner = AssociationId(9);
    let member = "LD0/MMXU1$ST$Obj$Nested$Public";
    model
        .data_sets
        .define_static_with_access(
            a.into(),
            [2, 0]
                .into_iter()
                .map(|index| {
                    DataSetMember::new(member.into(), Some(&AlternateAccess::Index(index))).unwrap()
                })
                .collect(),
        )
        .unwrap();
    model.data_sets.define_static(b.into(), vec![]).unwrap();
    model
        .data_sets
        .define_dynamic(owner, a.into(), vec![member.into()])
        .unwrap();
    let scope = DataSetScope::AssociationSpecific(owner);
    let before: Vec<_> = model.data_sets.definitions().cloned().collect();
    for rows in [
        vec![(DataSetScope::Static, a, b)],
        vec![(scope, a, moved), (scope, b, a)],
        vec![
            (DataSetScope::Static, a, moved),
            (DataSetScope::Static, b, moved),
        ],
        vec![(DataSetScope::Static, a, "$AA/local")],
    ] {
        assert!(model.rename_data_sets(&rows).is_err());
        assert_eq!(
            model.data_sets.definitions().cloned().collect::<Vec<_>>(),
            before
        );
    }
    model
        .rename_data_sets(&[
            (DataSetScope::Static, a, b),
            (DataSetScope::Static, b, a),
            (scope, a, moved),
        ])
        .unwrap();
    let selections: Vec<_> = model
        .data_sets
        .resolve(owner, b)
        .unwrap()
        .members_with_access()
        .collect();
    assert_eq!(
        selections,
        [
            (member, Some(AlternateAccess::Index(2))),
            (member, Some(AlternateAccess::Index(0)))
        ]
    );
    assert_eq!(
        model.data_sets.resolve(owner, a).unwrap().members,
        [] as [alloc::string::String; 0]
    );
    assert_eq!(model.data_sets.resolve(owner, moved).unwrap().scope, scope);
    assert!(model.data_sets.resolve(AssociationId(10), moved).is_none());
}
