//! Original SCL engineering through typed caller registration and actual periodic journal values.
use super::*;
use crate::{
    fixed_model::{FixedMmsModel, FixedModelLimits, FixedVariable},
    report_control::AssociationId,
};
use alloc::{string::String, vec, vec::Vec};
use openiec61850_mms::{
    caller_ied::rcb::TriggerOptions,
    data::{BorrowedData, Data, DataLimits, encode_data},
    journal::{CallerJournalRecordSlot, CallerJournalStore, CallerJournalStoreLimits},
    server::*,
    variable_access::{type_description::*, *},
};
use openiec61850_scl::version::SclEdition;

const SOURCE: &[u8] =
    include_bytes!("../../../../openiec61850-scl/tests/fixtures/server/caller_data_set.icd");

fn request(reference: &str) -> SclCallerDataSetPlanRequest<'_> {
    SclCallerDataSetPlanRequest {
        kind: DocumentKind::Icd,
        policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        selection: SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        reference,
        vendor: b"v",
        model: b"m",
        revision: b"r",
        build_limits: SclBuildLimits::default(),
        plan_limits: CallerDataSetPlanLimits::default(),
    }
}
fn original() -> FixedMmsModel {
    configured(SOURCE)
}
fn configured(input: &[u8]) -> FixedMmsModel {
    let r = request("GRID/LLN0$events");
    fixed_model_from_document(
        input,
        r.kind,
        r.policy,
        r.selection,
        r.vendor,
        r.model,
        r.revision,
        r.build_limits,
    )
    .unwrap()
}
fn alter_type(schema: &mut TypeDescription, mode: u8) {
    match schema {
        TypeDescription::Integer(width) if mode == 1 => *width = 32,
        TypeDescription::Array { element, .. } => alter_type(element, mode),
        TypeDescription::Structure(fields) => {
            if mode == 2 {
                fields[0].name = Some(b"renamed".to_vec());
            }
            for field in fields {
                alter_type(&mut field.description, mode);
            }
        }
        _ => (),
    }
}
fn with_target(
    plan: &CallerDataSetPlan,
    source: &FixedMmsModel,
    mode: u8,
    run: impl FnOnce(&CallerMmsModel<'_, '_, '_, '_>),
) {
    let definition = plan.definition().unwrap();
    let mut schemas = plan.schemas().to_vec();
    if mode == 1 || mode == 2 {
        let mut schema = decode_type(&schemas[0], plan.type_limits()).unwrap();
        alter_type(&mut schema, mode);
        schemas[0].clear();
        encode_type(&schema, plan.type_limits(), &mut schemas[0]).unwrap();
    }
    let mut buffers = Vec::new();
    let mut lengths = Vec::new();
    for member in definition.variables.iter() {
        let AccessResult::Success(value) = source.read_local(&VariableSpecification {
            name: member.name,
            alternate_access: None,
        }) else {
            panic!("source value")
        };
        let mut bytes = Vec::new();
        encode_data(&value, &mut bytes).unwrap();
        lengths.push(bytes.len());
        bytes.resize(bytes.len().max(256), 0);
        buffers.push(bytes);
    }
    let mut rows = definition
        .variables
        .iter()
        .zip(buffers.iter_mut())
        .zip(&schemas)
        .zip(lengths)
        .enumerate()
        .map(|(index, (((member, bytes), schema), length))| {
            let name = if mode == 3 && index == 0 {
                ObjectName::DomainSpecific {
                    domain_id: b"WRONG",
                    item_id: b"missing",
                }
            } else {
                member.name
            };
            let schema = if mode == 4 && index == 0 {
                None
            } else {
                Some(decode_type_borrowed(schema, plan.type_limits()).unwrap())
            };
            CallerMmsVariable::new(
                name,
                CallerMmsValue::attach(
                    bytes,
                    length,
                    schema,
                    DataLimits::default(),
                    plan.type_limits(),
                )
                .unwrap(),
                true,
            )
        })
        .collect::<Vec<_>>();
    let target = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    run(&target);
}

#[test]
fn source_array_bda_order_and_ldname_reach_original_periodic_history() {
    let mut source = original();
    let plan = caller_data_set_plan_from_document(SOURCE, request("GRID/LLN0$events")).unwrap();
    source
        .update_local(
            &VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"GRID",
                    item_id: b"LLN0$ST$Mod$stVal",
                },
                alternate_access: None,
            },
            &Data::Boolean(true),
        )
        .unwrap();
    assert_eq!(plan.reference(), "GRID/LLN0$events");
    let definition = plan.definition().unwrap();
    assert_eq!(
        definition.name,
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$events"
        }
    );
    assert_eq!(definition.variables.len(), 2);
    assert!(
        definition
            .variables
            .iter()
            .next()
            .unwrap()
            .alternate_access
            .is_some()
    );
    with_target(&plan, &source, 0, |target| {
        let mut bytes = [0; 1024];
        let mut slots = [CallerNamedListSlot::new(&mut bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        assert!(matches!(
            plan.install(target, &mut registry, CallerMmsReadLimits::default()),
            Err(CallerDataSetPlanError::Binding(
                CallerNamedListBindingError::Namespace
            ))
        ));
        assert!(registry.is_empty());
        registry.enable_bindings(616).unwrap();
        let refused = CallerMmsReadLimits {
            max_projection_work: 0,
            ..CallerMmsReadLimits::default()
        };
        assert!(plan.install(target, &mut registry, refused).is_err());
        assert!(registry.is_empty());
        let identity = plan
            .install(target, &mut registry, CallerMmsReadLimits::default())
            .unwrap();
        assert_eq!(
            (identity.namespace, identity.slot, identity.generation),
            (616, 0, 1)
        );
        assert!(
            plan.install(target, &mut registry, CallerMmsReadLimits::default())
                .is_err()
        );
        assert_eq!(registry.identity(definition.name, 99).unwrap(), identity);
        assert_eq!(
            registry.remove(definition.name, 99),
            Err(CallerNamedListError::NotDeletable)
        );
        let bound = registry.bind(identity, 99).unwrap();
        assert_eq!(bound.list().definition, definition);
        check_periodic_history(bound, target, plan.reference());
    });
}
fn check_periodic_history(
    bound: CallerMmsBoundDataSet<'_>,
    target: &CallerMmsModel<'_, '_, '_, '_>,
    reference: &str,
) {
    let mut record_bytes = [0; 512];
    let mut journal_slots = [CallerJournalRecordSlot::new(&mut record_bytes)];
    let mut journal = CallerJournalStore::attach(
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$journal",
        },
        &mut journal_slots,
        CallerJournalStoreLimits::default(),
    )
    .unwrap();
    let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(8).unwrap());
    control.configure_period(0, Some(5)).unwrap();
    control.configure(0, true, control.triggers()).unwrap();
    bound
        .validate_lcb(
            CallerMmsLcbBinding {
                domain: "GRID",
                logical_node: "LLN0",
                name: "events",
                data_set: reference,
                log_reference: "GRID/LLN0$journal",
            },
            &control,
            &journal,
        )
        .unwrap();
    let placeholder = CallerMmsSnapshotMember {
        index: 0,
        variable: BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"unused"),
            alternate_access: None,
        },
        reference: None,
    };
    let mut members = [placeholder; 2];
    let mut buffers = [[0; 128]; 2];
    let mut values = buffers.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    assert!(
        bound
            .poll_log_snapshot(
                5,
                &mut control,
                target,
                &mut journal,
                CallerMmsNamedLogSnapshot {
                    members: &mut members,
                    projection: CallerMmsReadLimits::default(),
                    values: &mut values,
                    record: CallerMmsJournalRecord {
                        entry_id: b"one",
                        time: &[0, 0, 0, 1],
                        time_key: 1,
                        tags: &[b"level", b"state"]
                    },
                }
            )
            .unwrap()
    );
    let values = journal
        .entry_at(0)
        .unwrap()
        .variables
        .iter()
        .map(|v| v.value)
        .collect::<Vec<_>>();
    assert_eq!(
        values,
        [BorrowedData::Integer(-7), BorrowedData::Boolean(true)]
    );
    assert_eq!((control.entries(), control.last_now()), (1, Some(5)));
}

#[test]
fn target_schema_and_storage_refusals_preserve_definitions_and_generation() {
    let source = original();
    let plan = source
        .caller_data_set_plan("GRID/LLN0$events", CallerDataSetPlanLimits::default())
        .unwrap();
    for mode in 1..=4 {
        with_target(&plan, &source, mode, |target| {
            let mut bytes = [0x55; 1024];
            let mut slots = [CallerNamedListSlot::new(&mut bytes)];
            let mut registry =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            registry.enable_bindings(617).unwrap();
            assert_eq!(
                plan.install(target, &mut registry, CallerMmsReadLimits::default()),
                Err(CallerDataSetPlanError::TargetSchema { index: 0 })
            );
            assert!(registry.is_empty());
            assert_eq!(registry.binding_namespace(), Some(617));
        });
    }
    with_target(&plan, &source, 0, |target| {
        let mut bytes = [0x55; 8];
        let mut slots = [CallerNamedListSlot::new(&mut bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(617).unwrap();
        assert!(
            plan.install(target, &mut registry, CallerMmsReadLimits::default())
                .is_err()
        );
        assert!(registry.is_empty());
        let slots = registry.into_slots();
        assert_eq!(slots[0].capacity(), 8);
    });
}

#[test]
fn virtual_aggregate_and_exact_static_selection_share_original_schemas() {
    let mut source = original();
    source
        .data_sets_mut()
        .define_dynamic(
            AssociationId(0),
            String::from("GRID/LLN0$events"),
            vec![String::from("GRID/LLN0$ST$Mod$stVal")],
        )
        .unwrap();
    let plan = source
        .caller_data_set_plan("GRID/LLN0$events", CallerDataSetPlanLimits::default())
        .unwrap();
    assert_eq!(plan.definition().unwrap().variables.len(), 2);
    let whole = caller_data_set_plan_from_document(SOURCE, request("GRID/LLN0$whole")).unwrap();
    assert_eq!(
        whole
            .definition()
            .unwrap()
            .variables
            .iter()
            .next()
            .unwrap()
            .name,
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$CF$Cfg"
        }
    );
    assert!(matches!(
        decode_type_borrowed(&whole.schemas()[0], whole.type_limits())
            .unwrap()
            .node(),
        BorrowedTypeDescription::Structure(_)
    ));
    with_target(&whole, &source, 0, |target| {
        let mut bytes = [0; 1024];
        let mut slots = [CallerNamedListSlot::new(&mut bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(618).unwrap();
        assert!(
            whole
                .install(target, &mut registry, CallerMmsReadLimits::default())
                .is_ok()
        );
    });
    assert!(matches!(
        source.caller_data_set_plan("ID/LLN0$events", CallerDataSetPlanLimits::default()),
        Err(CallerDataSetPlanError::UnknownDataSet)
    ));
}

#[test]
fn source_diagnostics_declarations_and_export_quotas_fail_closed() {
    let source = original();
    let plan = source
        .caller_data_set_plan("GRID/LLN0$events", CallerDataSetPlanLimits::default())
        .unwrap();
    let bytes = measure_define_named_variable_list_request(
        0,
        plan.definition().unwrap(),
        VariableAccessLimits::default(),
    )
    .unwrap()
        + plan.schemas().iter().map(Vec::len).sum::<usize>();
    let mut limits = CallerDataSetPlanLimits {
        maximum_encoded_bytes: bytes,
        ..CallerDataSetPlanLimits::default()
    };
    assert!(
        source
            .caller_data_set_plan(plan.reference(), limits)
            .is_ok()
    );
    limits.maximum_encoded_bytes -= 1;
    assert!(
        source
            .caller_data_set_plan(plan.reference(), limits)
            .is_err()
    );
    limits.maximum_encoded_bytes = 0;
    assert!(matches!(
        source.caller_data_set_plan(plan.reference(), limits),
        Err(CallerDataSetPlanError::Limits)
    ));
    limits = CallerDataSetPlanLimits::default();
    limits.definition.max_items = 1;
    assert!(
        source
            .caller_data_set_plan(plan.reference(), limits)
            .is_err()
    );
    limits = CallerDataSetPlanLimits::default();
    limits.types.max_nodes = 1;
    assert!(
        source
            .caller_data_set_plan(plan.reference(), limits)
            .is_err()
    );
    let invalid = String::from_utf8(SOURCE.to_vec())
        .unwrap()
        .replace("ix=\"1\"", "ix=\"9\"");
    assert!(matches!(
        caller_data_set_plan_from_document(invalid.as_bytes(), request(plan.reference())),
        Err(SclCallerDataSetPlanError::Build(_))
    ));
    let mut wrong = request(plan.reference());
    wrong.selection.access_point_name = "absent";
    assert!(caller_data_set_plan_from_document(SOURCE, wrong).is_err());
    let mut untyped = FixedMmsModel::new_variables(
        b"v",
        b"m",
        b"r",
        vec![FixedVariable {
            domain: b"D".to_vec(),
            item: b"v".to_vec(),
            encoded_value: vec![0x83, 1, 0],
        }],
        FixedModelLimits::default(),
    )
    .unwrap();
    untyped
        .data_sets_mut()
        .define_static(String::from("D/set"), vec![String::from("D/v")])
        .unwrap();
    assert!(matches!(
        untyped.caller_data_set_plan("D/set", CallerDataSetPlanLimits::default()),
        Err(CallerDataSetPlanError::SourceSchema { index: 0 })
    ));
    // A current Boolean value is insufficient: only an explicit declaration may supply its type.
    untyped
        .set_variable_type(
            ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: b"v",
            },
            TypeDescription::Boolean,
        )
        .unwrap();
    assert!(
        untyped
            .caller_data_set_plan("D/set", CallerDataSetPlanLimits::default())
            .is_ok()
    );
}

#[test]
fn two_checked_scl_definitions_replace_protected_lists_in_one_final_registry() {
    let xml = String::from_utf8(SOURCE.to_vec()).unwrap().replace("<DataSet name=\"whole\">", "<DataSet name=\"alternate\"><FCDA ldInst=\"D\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet><DataSet name=\"whole\">");
    let original = configured(xml.as_bytes());
    let revised = configured(xml.replace("ix=\"1\"", "ix=\"0\"").as_bytes());
    let references = ["GRID/LLN0$events", "GRID/LLN0$alternate"];
    let old = references.map(|reference| {
        original
            .caller_data_set_plan(reference, CallerDataSetPlanLimits::default())
            .unwrap()
    });
    let new = references.map(|reference| {
        revised
            .caller_data_set_plan(reference, CallerDataSetPlanLimits::default())
            .unwrap()
    });
    assert_ne!(old[0].encoded_definition(), new[0].encoded_definition());
    with_target(&old[0], &original, 0, |model| {
        let mut bytes = [[0; 1024]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            CallerNamedListLimits {
                max_lists: 2,
                max_total_members: 3,
                ..Default::default()
            },
        )
        .unwrap();
        registry.enable_bindings(619).unwrap();
        let previous = old.each_ref().map(|plan| {
            plan.install(model, &mut registry, CallerMmsReadLimits::default())
                .unwrap()
        });
        let proposals = new
            .each_ref()
            .map(|plan| plan.definition_for_model(model).unwrap());
        let updates = core::array::from_fn::<_, 2, _>(|index| CallerNamedListUpdate::Replace {
            expected: previous[index],
            association: 0,
            definition: proposals[index],
            owner: None,
            deletable: false,
        });
        let mut staging = [[0; 1024]; 2];
        let mut workspace = staging
            .each_mut()
            .map(|b| CallerNamedListUpdateSlot::new(b));
        {
            let batch = registry
                .prepare_update_batch(
                    model,
                    &updates,
                    CallerMmsReadLimits::default(),
                    2,
                    &mut workspace,
                )
                .unwrap();
            assert_eq!(
                batch
                    .bind_original(previous[0], 0)
                    .unwrap()
                    .list()
                    .definition,
                old[0].definition().unwrap()
            );
        }
        for (plan, identity) in old.iter().zip(previous) {
            assert_eq!(
                registry
                    .identity(plan.definition().unwrap().name, 0)
                    .unwrap(),
                identity
            );
        }
        let mut identities = [None; 2];
        registry
            .prepare_update_batch(
                model,
                &updates,
                CallerMmsReadLimits::default(),
                2,
                &mut workspace,
            )
            .unwrap()
            .commit_into(&mut identities)
            .unwrap();
        for (index, identity) in identities.into_iter().enumerate() {
            let identity = identity.unwrap();
            assert_eq!(identity.generation, 2);
            assert!(registry.bind(previous[index], 0).is_err());
            assert_eq!(
                registry.bind(identity, 0).unwrap().list().definition,
                new[index].definition().unwrap()
            );
        }
    });
}
