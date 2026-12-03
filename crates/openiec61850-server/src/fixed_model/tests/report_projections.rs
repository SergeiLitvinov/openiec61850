//! Projection/report regression scenarios queued for the combined verification pass.
use super::aggregate_authorization::aggregate_model;
use super::*;
use crate::data_set::DataSetMember;
use crate::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
use openiec61850_mms::variable_access::information_report::{
    InformationReportLimits, decode_information_report,
};
use openiec61850_mms::{BitString, variable_access::AlternateAccessBranch};

const OWNER: AssociationId = AssociationId(8);
fn define(model: &mut FixedMmsModel, set: &str, selections: &[AlternateAccess<'_>]) {
    model
        .data_sets
        .define_static_with_access(
            set.into(),
            selections
                .iter()
                .map(|access| {
                    DataSetMember::new("LD0/MMXU1$ST$Obj$Nested$Public".into(), Some(access))
                        .unwrap()
                })
                .collect(),
        )
        .unwrap();
}
fn add(model: &mut FixedMmsModel, set: &str) -> Result<(), FixedModelError> {
    model.add_report_control(
        b"LD0",
        b"LLN0$RP$r",
        ReportConfig {
            report_id: "LD0/LLN0$RP$r".into(),
            data_set: set.into(),
            class: ReportClass::Unbuffered,
            configuration_revision: 7,
            buffer_time: 0,
            integrity_period: None,
            triggers: TriggerOptions::all(),
        },
        ReportLimits::default(),
    )
}
#[allow(
    clippy::needless_pass_by_value,
    reason = "Test helper accepts temporary values for immediate encoding"
)]
fn write(model: &mut FixedMmsModel, item: &[u8], value: Data<'_>) -> WriteResult {
    model
        .write_remote(
            &VariableSpecification {
                name: name(item),
                alternate_access: None,
            },
            &value,
            OWNER,
        )
        .unwrap()
}
fn gi(model: &mut FixedMmsModel) -> Vec<u8> {
    for (item, value) in [
        (&b"LLN0$RP$r$RptEna"[..], Data::Boolean(true)),
        (&b"LLN0$RP$r$GI"[..], Data::Boolean(true)),
    ] {
        assert_eq!(write(model, item, value), WriteResult::Success);
    }
    model
        .poll_report(OWNER, 0, 65000, |_, _| true)
        .unwrap()
        .unwrap()
}
#[test]
fn ranges_and_all_elements_keep_distinct_inclusion_indexes_without_data_refs() {
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    define(
        &mut model,
        "LD0/LLN0$views",
        &[
            AlternateAccess::IndexRange {
                low_index: 0,
                number_of_elements: 2,
            },
            AlternateAccess::AllElements,
        ],
    );
    add(&mut model, "LD0/LLN0$views").unwrap();
    assert!(
        model
            .configure_report_options("LD0/LLN0$RP$r", [0x5c, 0x80])
            .is_err()
    );
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(true)),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            b"LLN0$RP$r$OptFlds",
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &[0x5c, 0x80]
            })
        ),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    let bytes = gi(&mut model);
    let report = decode_information_report(&bytes, InformationReportLimits::default()).unwrap();
    let arrays: Vec<_> = report
        .results
        .iter()
        .filter_map(|result| match result {
            AccessResult::Success(Data::Array(values)) => Some(values.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        arrays,
        vec![
            vec![Data::Unsigned(1), Data::Unsigned(2)],
            vec![Data::Unsigned(1), Data::Unsigned(2), Data::Unsigned(3)]
        ]
    );
}
pub(in crate::fixed_model) fn branch_report_model() -> FixedMmsModel {
    let branches = AlternateAccess::Branches(vec![
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(2)]),
        AlternateAccessBranch::Named {
            component_name: b"first",
            path: vec![AlternateAccessStep::Index(0)],
        },
    ]);
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    define(&mut model, "LD0/LLN0$branches", &[branches]);
    assert!(add(&mut model, "LD0/LLN0$branches").is_err());
    assert!(model.reports.is_empty());
    model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
    define(&mut model, "LD0/LLN0$scalar", &[AlternateAccess::Index(1)]);
    add(&mut model, "LD0/LLN0$scalar").unwrap();
    model
}

#[test]
fn branches_require_opt_in_and_rebind_preserves_order_and_revision() {
    let mut model = branch_report_model();
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(true)),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            b"LLN0$RP$r$DatSet",
            Data::VisibleString(b"LD0/LLN0$branches")
        ),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: name(b"LLN0$RP$r$ConfRev"),
            alternate_access: None
        }),
        AccessResult::Success(Data::Unsigned(8))
    );
    let bytes = gi(&mut model);
    let report = decode_information_report(&bytes, InformationReportLimits::default()).unwrap();
    assert!(
        report
            .results
            .contains(&AccessResult::Success(Data::Structure(vec![
                Data::Unsigned(3),
                Data::Unsigned(1)
            ])))
    );
}
#[test]
fn data_ref_incompatible_rebind_is_atomic() {
    let mut model = aggregate_model();
    define(&mut model, "LD0/LLN0$scalar", &[AlternateAccess::Index(1)]);
    define(&mut model, "LD0/LLN0$all", &[AlternateAccess::AllElements]);
    add(&mut model, "LD0/LLN0$scalar").unwrap();
    model
        .configure_report_options("LD0/LLN0$RP$r", [0x5c, 0x80])
        .unwrap();
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(true)),
        WriteResult::Success
    );
    let before = model.variables.clone();
    let before_rcb = model.read_local(&VariableSpecification {
        name: name(b"LLN0$RP$r"),
        alternate_access: None,
    });
    let AccessResult::Success(before_rcb) = before_rcb else {
        panic!("RCB")
    };
    let mut before_encoded = Vec::new();
    encode_data(&before_rcb, &mut before_encoded).unwrap();
    assert_eq!(
        write(
            &mut model,
            b"LLN0$RP$r$DatSet",
            Data::VisibleString(b"LD0/LLN0$all")
        ),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    assert_eq!(model.variables, before);
    let AccessResult::Success(after_rcb) = model.read_local(&VariableSpecification {
        name: name(b"LLN0$RP$r"),
        alternate_access: None,
    }) else {
        panic!("RCB")
    };
    let mut after_encoded = Vec::new();
    encode_data(&after_rcb, &mut after_encoded).unwrap();
    assert_eq!(after_encoded, before_encoded);
    assert_eq!(
        write(
            &mut model,
            b"LLN0$RP$r$OptFlds",
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &[0x58, 0x80]
            })
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            b"LLN0$RP$r$DatSet",
            Data::VisibleString(b"LD0/LLN0$all")
        ),
        WriteResult::Success
    );
}

#[test]
fn retained_branch_binding_prevents_policy_disable_even_after_registry_reset() {
    let mut model = aggregate_model();
    model
        .try_set_branch_access_policy(BranchAccessPolicy::OrderedStructure)
        .unwrap();
    define(
        &mut model,
        "LD0/LLN0$branches",
        &[AlternateAccess::Branches(vec![
            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(0)]),
            AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Index(1)]),
        ])],
    );
    add(&mut model, "LD0/LLN0$branches").unwrap();
    *model.data_sets_mut() =
        crate::data_set::DataSetRegistry::new(crate::data_set::DataSetLimits::default()).unwrap();
    assert!(
        model
            .try_set_branch_access_policy(BranchAccessPolicy::Disabled)
            .is_err()
    );
    assert_eq!(model.branch_access, BranchAccessPolicy::OrderedStructure);
    model.set_branch_access_policy(BranchAccessPolicy::Disabled);
    assert_eq!(model.branch_access, BranchAccessPolicy::OrderedStructure);
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(true)),
        WriteResult::Success
    );
}

#[test]
fn idle_report_removal_releases_binding_and_preserves_process_sets_and_cursor() {
    let mut model = aggregate_model();
    define(&mut model, "LD0/LLN0$set", &[AlternateAccess::AllElements]);
    add(&mut model, "LD0/LLN0$set").unwrap();
    model.report_cursor = 7;
    let before = model.variables.clone();
    model
        .remove_report_controls(&[name(b"LLN0$RP$r")], false)
        .unwrap();
    assert!(model.reports.is_empty());
    assert_eq!(model.report_cursor, 0);
    assert_eq!(model.variables, before);
    assert!(model.report_type(name(b"LLN0$RP$r$RptEna")).is_none());
    model
        .rename_variables_with_data_sets(&[(
            name(b"MMXU1$ST$Obj$Nested$Public"),
            name(b"MMXU1$ST$Samples$Values"),
        )])
        .unwrap();
    assert_eq!(
        model
            .data_sets
            .resolve(OWNER, "LD0/LLN0$set")
            .unwrap()
            .members,
        vec!["LD0/MMXU1$ST$Samples$Values"]
    );
    add(&mut model, "LD0/LLN0$set").unwrap();
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the full lifecycle with the same retained state"
)]
fn brcb_reconnect_assembles_resegmented_history_and_unsent_gi_tail() {
    use openiec61850_mms::{
        ied::report_data::{IedReport, ReportAssembler, ReportClass as WireClass},
        variable_access::information_report::OwnedInformationReport,
    };
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    let set = "LD0/LLN0$replay";
    model
        .data_sets
        .define_static(
            set.into(),
            [
                "LD0/MMXU1$ST$Obj$Public",
                "LD0/MMXU1$ST$Obj$Secret",
                "LD0/MMXU1$ST$Obj$Nested$Public",
                "LD0/MMXU1$ST$Obj$Nested$Secret",
            ]
            .into_iter()
            .map(Into::into)
            .collect(),
        )
        .unwrap();
    model
        .add_report_control(
            b"LD0",
            b"LLN0$BR$b",
            ReportConfig {
                report_id: "replay".into(),
                data_set: set.into(),
                class: ReportClass::Buffered,
                configuration_revision: 7,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits {
                max_report_entries: 2,
                ..ReportLimits::default()
            },
        )
        .unwrap();
    model
        .configure_report_options("LD0/LLN0$BR$b", [0x76, 0x80])
        .unwrap();
    let decode = |frame: &[u8]| {
        let envelope =
            OwnedInformationReport::decode(frame, InformationReportLimits::default()).unwrap();
        IedReport::decode(&envelope, WireClass::Buffered, 4).unwrap()
    };
    assert_eq!(
        write(&mut model, b"LLN0$BR$b$RptEna", Data::Boolean(true)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, b"LLN0$BR$b$GI", Data::Boolean(true)),
        WriteResult::Success
    );
    let prefix = model
        .poll_report(OWNER, 0, 65000, |_, _| true)
        .unwrap()
        .unwrap();
    let original = decode(&prefix);
    assert_eq!(original.members.len(), 2);
    assert!(original.more_segments);
    model.report_queued(OWNER);
    model.disconnect(OWNER);

    for (replacement, budget, segments) in [
        (AssociationId(OWNER.0 + 1), prefix.len() - 1, 4),
        (AssociationId(OWNER.0 + 2), 65000, 3),
    ] {
        if segments == 4 {
            assert_eq!(
                model
                    .write_remote(
                        &VariableSpecification {
                            name: name(b"LLN0$BR$b$EntryID"),
                            alternate_access: None
                        },
                        &Data::OctetString(&[0; 8]),
                        replacement,
                    )
                    .unwrap(),
                WriteResult::Success
            );
        }
        assert_eq!(
            model
                .write_remote(
                    &VariableSpecification {
                        name: name(b"LLN0$BR$b$RptEna"),
                        alternate_access: None,
                    },
                    &Data::Boolean(true),
                    replacement
                )
                .unwrap(),
            WriteResult::Success
        );
        let mut assembler = ReportAssembler::new(4, 4096, 4);
        for sequence in 0..segments {
            let frame = model
                .poll_report(replacement, 0, budget, |_, _| true)
                .unwrap()
                .unwrap();
            assert!(frame.len() <= budget);
            let part = decode(&frame);
            assert_eq!(part.subsequence, Some(sequence));
            assert_eq!(part.entry_id, original.entry_id);
            assert_eq!(part.timestamp, original.timestamp);
            if segments == 4 {
                assert_eq!(part.buffer_overflow, Some(true));
            }
            let complete = assembler.push(part).unwrap();
            if sequence + 1 == segments {
                let complete = complete.unwrap();
                assert!(complete.members.iter().map(|member| member.index).eq(0..4));
            } else {
                assert!(complete.is_none());
            }
            // Interrupt the first replacement before it can admit the final segment.
            if segments != 4 || sequence + 1 != segments {
                model.report_queued(replacement);
            }
        }
        model.disconnect(replacement);
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn data_set_migration_replays_original_width_and_permissions_after_late_log_refusal() {
    use crate::data_set::DataSetScope;
    use openiec61850_mms::{
        ied::report_data::{IedReport, ReportClass as WireClass},
        variable_access::{
            NamedVariableListWithAccess, encode_define_named_variable_list_request_with_access,
            information_report::OwnedInformationReport,
        },
    };
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    let set = "LD0/LLN0$migration";
    let private = "LD0/MMXU1$ST$Obj$Secret";
    model
        .data_sets
        .define_static(
            set.into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into(), private.into()],
        )
        .unwrap();
    model
        .add_report_control(
            b"LD0",
            b"LLN0$BR$b",
            ReportConfig {
                report_id: "history".into(),
                data_set: set.into(),
                class: ReportClass::Buffered,
                configuration_revision: 7,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    model
        .configure_report_options("LD0/LLN0$BR$b", [0x7b, 0x80])
        .unwrap();
    model
        .add_log_control(b"LD0", b"LLN0$LG$log", set, "LD0/LLN0$journal", 100, 0x40)
        .unwrap();
    let decode = |bytes: &[u8]| {
        let envelope =
            OwnedInformationReport::decode(bytes, InformationReportLimits::default()).unwrap();
        IedReport::decode(&envelope, WireClass::Buffered, 2).unwrap()
    };
    let enable = |model: &mut FixedMmsModel| {
        assert_eq!(
            write(model, b"LLN0$BR$b$RptEna", Data::Boolean(true)),
            WriteResult::Success
        );
    };
    enable(&mut model);
    assert_eq!(
        write(&mut model, b"LLN0$BR$b$GI", Data::Boolean(true)),
        WriteResult::Success
    );
    let original = decode(
        &model
            .poll_report(OWNER, 0, 65000, |_, _| true)
            .unwrap()
            .unwrap(),
    );
    model.report_queued(OWNER);
    model.disconnect(OWNER);
    let mut bytes = Vec::new();
    encode_define_named_variable_list_request_with_access(
        1,
        &NamedVariableListWithAccess {
            name: name(b"LLN0$migration"),
            variables: vec![VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Public"),
                alternate_access: None,
            }],
        },
        &mut bytes,
    )
    .unwrap();
    let rows = [(DataSetScope::Static, bytes.as_slice())];
    let migrate = |model: &mut FixedMmsModel| {
        model.replace_data_sets_with_observers_policy(&rows, 8192, ReportHistoryPolicy::Preserve)
    };
    assert_eq!(
        write(&mut model, b"LLN0$LG$log$LogEna", Data::Boolean(true)),
        WriteResult::Success
    );
    assert!(matches!(
        migrate(&mut model),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(model.reports[0].static_seed().configuration_revision, 7);
    assert_eq!(
        model
            .data_sets
            .static_definition(set)
            .unwrap()
            .members
            .len(),
        2
    );
    assert_eq!(
        write(&mut model, b"LLN0$LG$log$LogEna", Data::Boolean(false)),
        WriteResult::Success
    );
    migrate(&mut model).unwrap();
    model
        .rebind_report_controls(&[(name(b"LLN0$BR$b"), set)], true)
        .unwrap();
    enable(&mut model);
    assert!(
        model
            .poll_report(OWNER, 0, 65000, |_, member| member != private)
            .unwrap()
            .is_none()
    );
    enable(&mut model);
    let replay = decode(
        &model
            .poll_report(OWNER, 0, 65000, |_, _| true)
            .unwrap()
            .unwrap(),
    );
    assert_eq!(replay.member_count, 2);
    assert_eq!(replay.configuration_revision, Some(7));
    assert_eq!(replay.entry_id, original.entry_id);
    assert_eq!(replay.timestamp, original.timestamp);
    assert_eq!(replay.members, original.members);
    model.report_queued(OWNER);
    assert_eq!(
        write(&mut model, b"LLN0$BR$b$GI", Data::Boolean(true)),
        WriteResult::Success
    );
    let fresh = decode(
        &model
            .poll_report(OWNER, 0, 65000, |_, member| member != private)
            .unwrap()
            .unwrap(),
    );
    assert_eq!(fresh.member_count, 1);
    assert_eq!(fresh.configuration_revision, Some(8));
    assert_ne!(fresh.entry_id, original.entry_id);
}

#[test]
fn urcb_handoff_discards_unadmitted_output_and_requires_new_gi() {
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    let set = "LD0/LLN0$handoff";
    define(&mut model, set, &[AlternateAccess::Index(2)]);
    add(&mut model, set).unwrap();
    let old = gi(&mut model);
    let replacement = AssociationId(OWNER.0 + 1);
    let write_for = |model: &mut FixedMmsModel, item, owner| {
        model
            .write_remote(
                &VariableSpecification {
                    name: name(item),
                    alternate_access: None,
                },
                &Data::Boolean(true),
                owner,
            )
            .unwrap()
    };
    assert_eq!(
        write_for(&mut model, b"LLN0$RP$r$RptEna", replacement),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert!(
        model
            .poll_report(replacement, 0, 65000, |_, _| true)
            .unwrap()
            .is_none()
    );
    model.report_queued(replacement);
    assert_eq!(
        model.poll_report(OWNER, 0, 65000, |_, _| true).unwrap(),
        Some(old)
    );

    model.disconnect(OWNER);
    assert_eq!(
        write_for(&mut model, b"LLN0$RP$r$RptEna", replacement),
        WriteResult::Success
    );
    assert!(
        model
            .poll_report(replacement, 0, 65000, |_, _| true)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        write_for(&mut model, b"LLN0$RP$r$GI", replacement),
        WriteResult::Success
    );
    let fresh = model
        .poll_report(replacement, 0, 65000, |_, _| true)
        .unwrap()
        .unwrap();
    model.report_queued(OWNER);
    assert_eq!(
        model
            .poll_report(replacement, 0, 65000, |_, _| true)
            .unwrap(),
        Some(fresh)
    );
    model.report_queued(replacement);
    assert!(
        model
            .poll_report(replacement, 0, 65000, |_, _| true)
            .unwrap()
            .is_none()
    );
}

#[test]
fn report_teardown_preserves_pending_output_of_surviving_control() {
    let mut model = aggregate_model();
    let retired_set = "LD0/LLN0$retired";
    let active_set = "LD0/LLN0$active";
    define(&mut model, retired_set, &[AlternateAccess::Index(0)]);
    define(&mut model, active_set, &[AlternateAccess::Index(2)]);
    let retired = name(b"LLN0$RP$retired");
    model
        .add_report_control(
            b"LD0",
            b"LLN0$RP$retired",
            ReportConfig {
                report_id: "retired".into(),
                data_set: retired_set.into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    add(&mut model, active_set).unwrap();
    model.report_cursor = 1;
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    let pending = gi(&mut model);

    assert!(matches!(
        model.remove_report_controls(&[retired, name(b"LLN0$RP$r")], true),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(model.reports.len(), 2);
    assert_eq!(model.report_cursor, 1);

    model.remove_report_controls(&[retired], false).unwrap();
    assert_eq!(model.report_cursor, 0);
    model
        .remove_data_sets(&[(crate::data_set::DataSetScope::Static, retired_set)])
        .unwrap();
    assert_eq!(
        model.poll_report(OWNER, 0, 65000, |_, _| true).unwrap(),
        Some(pending)
    );
    model.report_queued(OWNER);
    assert_eq!(
        model.poll_report(OWNER, 0, 65000, |_, _| true).unwrap(),
        None
    );

    model.disconnect(OWNER);
    model
        .remove_report_controls(&[name(b"LLN0$RP$r")], false)
        .unwrap();
    add(&mut model, active_set).unwrap();
    let bytes = gi(&mut model);
    let report = decode_information_report(&bytes, InformationReportLimits::default()).unwrap();
    let last_value = report.results.iter().rev().find_map(|result| match result {
        AccessResult::Success(Data::Unsigned(value)) => Some(*value),
        _ => None,
    });
    assert_eq!(last_value, Some(3));
}

#[test]
fn report_removal_admits_all_targets_and_rejects_owner_and_metadata_dependencies() {
    let mut model = aggregate_model();
    define(&mut model, "LD0/LLN0$set", &[AlternateAccess::AllElements]);
    add(&mut model, "LD0/LLN0$set").unwrap();
    assert!(
        model
            .remove_report_controls(&[name(b"LLN0$RP$r"), name(b"LLN0$RP$missing")], true)
            .is_err()
    );
    assert!(
        model
            .remove_report_controls(&[name(b"LLN0$RP$r"), name(b"LLN0$RP$r")], true)
            .is_err()
    );
    assert_eq!(model.reports.len(), 1);
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(true)),
        WriteResult::Success
    );
    assert!(
        model
            .remove_report_controls(&[name(b"LLN0$RP$r")], true)
            .is_err()
    );
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(false)),
        WriteResult::Success
    );
    model
        .data_sets
        .define_static(
            "LD0/LLN0$metadata".into(),
            vec!["LD0/LLN0$RP$r$RptEna".into()],
        )
        .unwrap();
    assert!(
        model
            .remove_report_controls(&[name(b"LLN0$RP$r")], true)
            .is_err()
    );
    assert_eq!(model.reports.len(), 1);
}
#[test]
fn disabled_buffered_report_history_requires_explicit_discard() {
    let mut model = aggregate_model();
    define(&mut model, "LD0/LLN0$set", &[AlternateAccess::AllElements]);
    model
        .add_report_control(
            b"LD0",
            b"LLN0$BR$b",
            ReportConfig {
                report_id: "buffered".into(),
                data_set: "LD0/LLN0$set".into(),
                class: ReportClass::Buffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    model
        .update_batch(&[(
            VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Nested$Public"),
                alternate_access: Some(AlternateAccess::Index(0)),
            },
            Data::Unsigned(77),
        )])
        .unwrap();
    let mut replacement = Vec::new();
    openiec61850_mms::variable_access::encode_define_named_variable_list_request_with_access(
        1,
        &openiec61850_mms::variable_access::NamedVariableListWithAccess {
            name: name(b"LLN0$set"),
            variables: vec![VariableSpecification {
                name: name(b"MMXU1$ST$Obj$Nested$Public"),
                alternate_access: Some(AlternateAccess::Index(1)),
            }],
        },
        &mut replacement,
    )
    .unwrap();
    let rows = [(
        crate::data_set::DataSetScope::Static,
        replacement.as_slice(),
    )];
    let original = model.reports[0].bound_data_set().clone();
    assert!(matches!(
        model.replace_data_sets_with_observers(&rows, 8192, false),
        Err(FixedModelError::AccessDenied)
    ));
    assert_eq!(model.reports[0].bound_data_set(), &original);
    assert_eq!(model.reports[0].static_seed().configuration_revision, 1);
    assert!(
        model
            .remove_report_controls(&[name(b"LLN0$BR$b")], false)
            .is_err()
    );
    assert_eq!(model.reports.len(), 1);
    model
        .replace_data_sets_with_observers(&rows, 8192, true)
        .unwrap();
    assert_eq!(model.reports[0].static_seed().configuration_revision, 2);
    assert_eq!(
        model.reports[0]
            .bound_data_set()
            .members_with_access()
            .next()
            .unwrap()
            .1,
        Some(AlternateAccess::Index(1))
    );
    model
        .remove_report_controls(&[name(b"LLN0$BR$b")], false)
        .unwrap();
    assert!(model.reports.is_empty());
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: name(b"MMXU1$ST$Obj$Nested$Public"),
            alternate_access: Some(AlternateAccess::Index(0))
        }),
        AccessResult::Success(Data::Unsigned(77))
    );
}

#[test]
fn data_set_removal_respects_retained_report_scope_and_explicit_teardown_order() {
    use crate::data_set::DataSetScope;
    let mut model = aggregate_model();
    let set = "LD0/LLN0$set";
    define(&mut model, set, &[AlternateAccess::AllElements]);
    add(&mut model, set).unwrap();
    model
        .data_sets
        .define_dynamic(
            AssociationId(19),
            set.into(),
            vec!["LD0/MMXU1$ST$Obj$Public".into()],
        )
        .unwrap();
    model
        .remove_data_sets(&[(DataSetScope::AssociationSpecific(AssociationId(19)), set)])
        .unwrap();
    assert!(
        model
            .remove_data_sets(&[(DataSetScope::Static, set)])
            .is_err()
    );
    model
        .remove_report_controls(&[name(b"LLN0$RP$r")], false)
        .unwrap();
    model
        .remove_data_sets(&[(DataSetScope::Static, set)])
        .unwrap();
    model
        .rename_variables(&[(
            name(b"MMXU1$ST$Obj$Nested$Public"),
            name(b"MMXU1$ST$Samples$Values"),
        )])
        .unwrap();
}

#[test]
fn engineering_report_rebind_reseeds_selected_gi_and_updates_revision_without_owner() {
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    define(&mut model, "LD0/LLN0$old", &[AlternateAccess::Index(0)]);
    define(
        &mut model,
        "LD0/LLN0$new",
        &[AlternateAccess::Index(2), AlternateAccess::Index(0)],
    );
    add(&mut model, "LD0/LLN0$old").unwrap();
    let process = model.variables.clone();
    model
        .rebind_report_controls(&[(name(b"LLN0$RP$r"), "LD0/LLN0$new")], false)
        .unwrap();
    assert_eq!(model.reports[0].bound_data_set().reference, "LD0/LLN0$new");
    assert_eq!(model.reports[0].static_seed().configuration_revision, 8);
    assert_eq!(model.variables, process);
    assert_eq!(
        model.read_local(&VariableSpecification {
            name: name(b"LLN0$RP$r$Resv"),
            alternate_access: None
        }),
        AccessResult::Success(Data::Boolean(false))
    );
    let bytes = gi(&mut model);
    let report = decode_information_report(&bytes, InformationReportLimits::default()).unwrap();
    let values: Vec<_> = report
        .results
        .iter()
        .filter_map(|result| match result {
            AccessResult::Success(Data::Unsigned(value)) => Some(*value),
            _ => None,
        })
        .collect();
    assert!(values.ends_with(&[3, 1]));
}
#[test]
fn engineering_report_rebind_rejects_late_errors_owner_and_metadata_without_revision_change() {
    let mut model = aggregate_model();
    define(&mut model, "LD0/LLN0$old", &[AlternateAccess::Index(0)]);
    define(&mut model, "LD0/LLN0$new", &[AlternateAccess::Index(2)]);
    add(&mut model, "LD0/LLN0$old").unwrap();
    for rows in [
        vec![
            (name(b"LLN0$RP$r"), "LD0/LLN0$new"),
            (name(b"LLN0$RP$missing"), "LD0/LLN0$new"),
        ],
        vec![
            (name(b"LLN0$RP$r"), "LD0/LLN0$new"),
            (name(b"LLN0$RP$r"), "LD0/LLN0$new"),
        ],
        vec![(name(b"LLN0$RP$r"), "LD0/LLN0$missing")],
    ] {
        assert!(model.rebind_report_controls(&rows, true).is_err());
        assert_eq!(model.reports[0].static_seed().configuration_revision, 7);
        assert_eq!(model.reports[0].bound_data_set().reference, "LD0/LLN0$old");
    }
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(true)),
        WriteResult::Success
    );
    assert!(
        model
            .rebind_report_controls(&[(name(b"LLN0$RP$r"), "LD0/LLN0$new")], true)
            .is_err()
    );
    assert_eq!(
        write(&mut model, b"LLN0$RP$r$Resv", Data::Boolean(false)),
        WriteResult::Success
    );
    model
        .data_sets
        .define_static(
            "LD0/LLN0$metadata".into(),
            vec!["LD0/LLN0$RP$r$ConfRev".into()],
        )
        .unwrap();
    assert!(
        model
            .rebind_report_controls(&[(name(b"LLN0$RP$r"), "LD0/LLN0$new")], false)
            .is_err()
    );
    assert_eq!(model.reports[0].static_seed().configuration_revision, 7);
}

#[test]
fn engineering_report_rename_moves_all_virtual_fields_and_keeps_configuration_and_gi() {
    let mut model = aggregate_model();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    define(&mut model, "LD0/LLN0$set", &[AlternateAccess::Index(2)]);
    add(&mut model, "LD0/LLN0$set").unwrap();
    model.report_cursor = 5;
    model
        .rename_report_controls(&[(
            name(b"LLN0$RP$r"),
            ObjectName::DomainSpecific {
                domain_id: b"Other",
                item_id: b"LLN0$RP$new",
            },
        )])
        .unwrap();
    assert_eq!(model.reports[0].static_seed().domain, b"Other");
    assert_eq!(model.reports[0].static_seed().item, b"LLN0$RP$new");
    assert_eq!(model.reports[0].static_seed().report_id, "LD0/LLN0$RP$r");
    assert_eq!(model.reports[0].static_seed().configuration_revision, 7);
    assert_eq!(model.report_cursor, 5);
    assert!(model.report_type(name(b"LLN0$RP$r$RptEna")).is_none());
    for (suffix, value) in [
        (&b"$RptEna"[..], Data::Boolean(true)),
        (&b"$GI"[..], Data::Boolean(true)),
    ] {
        let mut item = b"LLN0$RP$new".to_vec();
        item.extend_from_slice(suffix);
        assert_eq!(
            model
                .write_remote(
                    &VariableSpecification {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"Other",
                            item_id: &item
                        },
                        alternate_access: None
                    },
                    &value,
                    OWNER
                )
                .unwrap(),
            WriteResult::Success
        );
    }
    let report = model
        .poll_report(OWNER, 0, 65000, |_, _| true)
        .unwrap()
        .unwrap();
    assert!(
        decode_information_report(&report, InformationReportLimits::default())
            .unwrap()
            .results
            .contains(&AccessResult::Success(Data::Unsigned(3)))
    );
}
#[test]
fn engineering_report_rename_rejects_class_change_late_error_and_dependencies_atomically() {
    let mut model = aggregate_model();
    define(&mut model, "LD0/LLN0$set", &[AlternateAccess::Index(0)]);
    add(&mut model, "LD0/LLN0$set").unwrap();
    for rows in [
        vec![(name(b"LLN0$RP$r"), name(b"LLN0$BR$new"))],
        vec![
            (name(b"LLN0$RP$r"), name(b"LLN0$RP$new")),
            (name(b"LLN0$RP$missing"), name(b"LLN0$RP$other")),
        ],
        vec![
            (name(b"LLN0$RP$r"), name(b"LLN0$RP$new")),
            (name(b"LLN0$RP$r"), name(b"LLN0$RP$other")),
        ],
    ] {
        assert!(model.rename_report_controls(&rows).is_err());
        assert_eq!(model.reports[0].static_seed().item, b"LLN0$RP$r");
    }
    model
        .data_sets
        .define_static(
            "LD0/LLN0$metadata".into(),
            vec!["LD0/LLN0$RP$r$ConfRev".into()],
        )
        .unwrap();
    assert!(
        model
            .rename_report_controls(&[(name(b"LLN0$RP$r"), name(b"LLN0$RP$new"))])
            .is_err()
    );
    assert_eq!(model.reports[0].static_seed().item, b"LLN0$RP$r");
}
