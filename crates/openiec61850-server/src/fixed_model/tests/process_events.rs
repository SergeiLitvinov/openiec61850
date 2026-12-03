//! Original regression vectors for declaration policies and transactional process events.
use super::runtime_mapping::{spec, write};
use super::*;
use crate::logging::{LogLimits, LogStore};
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use alloc::boxed::Box;
use openiec61850_mms::{
    BitString,
    variable_access::information_report::{InformationReportLimits, decode_information_report},
};
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};

const OWNER: AssociationId = AssociationId(71);
pub(super) fn source(flags: &str) -> String {
    source_with_events(
        include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid"),
        flags,
    )
}
fn source_with_events(xml: &str, flags: &str) -> String {
    xml
        .replace("bType=\"BOOLEAN\" fc=\"ST\" dchg=\"true\"", &format!("bType=\"BOOLEAN\" fc=\"ST\" {flags}"))
        .replace("<TrgOps dchg=\"true\" gi=\"true\"/>", "<TrgOps dchg=\"true\" qchg=\"true\" dupd=\"true\" gi=\"true\"/>")
        .replace("<DataSet name=", "<Log name=\"eventsLog\"/><LogControl name=\"log\" datSet=\"events\" logName=\"eventsLog\" logEna=\"true\"><TrgOps dchg=\"true\" qchg=\"true\" dupd=\"true\"/></LogControl><DataSet name=")
}
pub(super) fn build(xml: &str) -> FixedMmsModel {
    build_with_edition(xml, SclEdition::Edition2_1)
}
fn build_with_edition(xml: &str, edition: SclEdition) -> FixedMmsModel {
    let mut model = fixed_model_from_document(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(edition),
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"test",
        b"events",
        b"1",
        SclBuildLimits::default(),
    )
    .unwrap();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$RP$report01$Resv",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$RP$report01$RptEna",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    model
}
pub(super) fn next_report(model: &mut FixedMmsModel) -> Option<(u8, Vec<u8>)> {
    let bytes = model
        .poll_report(OWNER, model.now, 65000, |_, _| true)
        .unwrap()?;
    let report = decode_information_report(&bytes, InformationReportLimits::default()).unwrap();
    let AccessResult::Success(Data::BitString(reason)) = report.results.last().unwrap() else {
        panic!("reason")
    };
    let AccessResult::Success(value) = &report.results[report.results.len() - 2] else {
        panic!("value")
    };
    let mut encoded = Vec::new();
    encode_data(value, &mut encoded).unwrap();
    let mask = reason.bytes[0];
    model.report_queued(OWNER);
    Some((mask, encoded))
}
fn update(model: &mut FixedMmsModel, value: bool) {
    assert_eq!(
        model
            .update_local(&spec(b"LLN0$ST$Mod$stVal"), &Data::Boolean(value))
            .unwrap(),
        WriteResult::Success
    );
}

#[test]
fn unchanged_updates_are_events_only_when_declared_and_rcb_lcb_enabled() {
    for (flags, expected) in [
        ("", None),
        ("dchg=\"true\"", None),
        ("dupd=\"true\"", Some(16)),
    ] {
        let mut model = build(&source(flags));
        update(&mut model, false);
        assert_eq!(next_report(&mut model).map(|r| r.0), expected);
        assert_eq!(
            model.journals[0].store.entries().count(),
            usize::from(expected.is_some())
        );
        model.poll_logs(1).unwrap();
        model.poll_logs(2).unwrap();
        assert!(next_report(&mut model).is_none());
        assert_eq!(
            model.journals[0].store.entries().count(),
            usize::from(expected.is_some())
        );
    }
    let mut model = build(&source("dupd=\"true\"").replace(" qchg=\"true\" dupd=\"true\"", ""));
    update(&mut model, false);
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);
}

#[test]
fn declaration_flags_and_combined_reasons_are_preserved_on_the_wire() {
    let mut model = build(&source(""));
    update(&mut model, true);
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);
    let mut model = build(&source("dchg=\"true\" dupd=\"true\""));
    update(&mut model, true);
    assert_eq!(
        next_report(&mut model).unwrap(),
        (0x50, vec![0x83, 1, 0xff])
    );
    assert!(next_report(&mut model).is_none()); // one update, one combined reason
    assert_eq!(
        model.journals[0].store.entries().next().unwrap().reason,
        0x50
    );
}

#[test]
fn journal_preserves_a_b_a_between_polls_and_ignores_failed_writes() {
    let mut model = build(&source("dchg=\"true\""));
    update(&mut model, true);
    update(&mut model, false);
    assert_eq!(model.journals[0].store.entries().count(), 2);
    let mut values = Vec::new();
    for entry in model.journals[0].store.entries() {
        let Data::Structure(fields) = decode_data(&entry.encoded_data).unwrap() else {
            panic!("log entry")
        };
        assert_eq!(entry.reason, 64);
        values.push(fields[1] == Data::Boolean(true));
    }
    assert_eq!(values, [true, false]);
    assert_eq!(
        model
            .update_local(&spec(b"LLN0$ST$Mod$stVal"), &Data::Integer(1))
            .unwrap(),
        WriteResult::Failure(TYPE_INCONSISTENT)
    );
    model.poll_logs(10).unwrap();
    assert_eq!(model.journals[0].store.entries().count(), 2);
}

#[test]
fn aggregate_report_identifies_quality_by_declaration_not_member_name() {
    let xml = source("dchg=\"true\"")
        .replace(" daName=\"stVal\"", "")
        .replace(
            "</DOType>",
            "<DA name=\"qual\" bType=\"Quality\" fc=\"ST\" qchg=\"true\"/></DOType>",
        );
    let mut model = build(&xml);
    let quality = Data::BitString(BitString {
        unused_bits: 3,
        bytes: &[0x80, 0],
    });
    model
        .update_batch(&[
            (spec(b"LLN0$ST$Mod$stVal"), Data::Boolean(true)),
            (spec(b"LLN0$ST$Mod$qual"), quality),
        ])
        .unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 0x60);
    assert_eq!(
        model.journals[0].store.entries().next().unwrap().reason,
        0x60
    );
    assert!(next_report(&mut model).is_none());
}

#[test]
fn selected_array_update_does_not_notify_sibling_and_sdo_policies_survive_materialization() {
    let xml = source("dchg=\"true\"")
        .replace("doName=\"Mod\" daName=\"stVal\"", "doName=\"Mod.arr\"")
        .replace("</DOType>", "<SDO name=\"arr\" type=\"nested\" count=\"2\"/></DOType>")
        .replace("</DataTypeTemplates>", "<DOType id=\"nested\" cdc=\"SPS\"><DA name=\"val\" bType=\"BOOLEAN\" fc=\"ST\" dupd=\"true\"/><DA name=\"qual\" bType=\"Quality\" fc=\"ST\" qchg=\"true\"/></DOType></DataTypeTemplates>");
    let mut model = build(&xml);
    let mut selected = spec(b"LLN0$ST$Mod$arr");
    selected.alternate_access = Some(AlternateAccess::Path(vec![
        AlternateAccessStep::Index(1),
        AlternateAccessStep::Component(b"qual"),
    ]));
    model
        .update_local(
            &selected,
            &Data::BitString(BitString {
                unused_bits: 3,
                bytes: &[0x80, 0],
            }),
        )
        .unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 32); // no spurious dupd from val
    model
        .update_local(
            &selected,
            &Data::BitString(BitString {
                unused_bits: 3,
                bytes: &[0x80, 0],
            }),
        )
        .unwrap();
    assert!(next_report(&mut model).is_none());
    selected.alternate_access = Some(AlternateAccess::Path(vec![
        AlternateAccessStep::Index(0),
        AlternateAccessStep::Component(b"val"),
    ]));
    model
        .update_local(&selected, &Data::Boolean(false))
        .unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 16);
}

#[test]
fn batch_captures_final_state_once_and_rejects_all_events_on_late_type_failure() {
    let mut model = build(&source("dchg=\"true\" dupd=\"true\""));
    let target = spec(b"LLN0$ST$Mod$stVal");
    assert!(
        model
            .update_batch(&[
                (target.clone(), Data::Boolean(true)),
                (target.clone(), Data::Integer(1))
            ])
            .is_err()
    );
    assert_eq!(
        model.read_local(&target),
        AccessResult::Success(Data::Boolean(false))
    );
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);
    model
        .update_batch(&[
            (target.clone(), Data::Boolean(true)),
            (target, Data::Boolean(false)),
        ])
        .unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 16);
    assert_eq!(model.journals[0].store.entries().count(), 1);
}

#[test]
fn log_failure_rolls_back_values_reports_and_prior_log_commit() {
    let mut model = build(&source("dchg=\"true\""));
    model
        .add_log_control(
            b"TestIEDLD0",
            b"LLN0$LG$second",
            "TestIEDLD0/LLN0$events",
            "TestIEDLD0/LLN0$second",
            0,
            64,
        )
        .unwrap();
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$LG$second$LogEna",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    model.journals[1].store = LogStore::new(LogLimits {
        max_entries: 2,
        max_entry_octets: 1,
        max_total_octets: 1,
        max_query_entries: 2,
    })
    .unwrap();
    assert!(
        model
            .update_local(&spec(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
            .is_err()
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$ST$Mod$stVal")),
        AccessResult::Success(Data::Boolean(false))
    );
    assert!(next_report(&mut model).is_none());
    assert!(
        model
            .journals
            .iter()
            .all(|j| j.store.entries().count() == 0)
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$LG$log$NewEntr")),
        AccessResult::Success(Data::OctetString(&[0; 8]))
    );
}

#[test]
fn missing_log_clock_rejects_process_transaction_and_can_be_retried() {
    let mut model = build(&source("dchg=\"true\""));
    model.set_utc_time([0, 0, 0, 0, 0, 0, 0, 0x60]);
    assert!(
        model
            .update_local(&spec(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
            .is_err()
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$ST$Mod$stVal")),
        AccessResult::Success(Data::Boolean(false))
    );
    assert!(next_report(&mut model).is_none());
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    update(&mut model, true);
    assert_eq!(model.journals[0].store.entries().count(), 1);
}

#[test]
fn repeated_report_enable_preserves_integrity_and_deadband() {
    let xml = source("dchg=\"true\"")
        .replace("bType=\"BOOLEAN\"", "bType=\"INT32\"")
        .replace("<Val>false</Val>", "<Val>0</Val>")
        .replace(r#"indexed="true""#, r#"indexed="true" intgPd="100""#)
        .replace("<TrgOps ", r#"<TrgOps period="true" "#);
    let mut model = build(&xml);
    let target = spec(b"LLN0$ST$Mod$stVal");
    model.set_deadband(target.name, Some(10.0)).unwrap();
    model.set_time(99);
    assert_eq!(
        model.update_local(&target, &Data::Integer(5)).unwrap(),
        WriteResult::Success
    );
    assert!(next_report(&mut model).is_none());
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$RP$report01$RptEna",
            Data::Boolean(true),
        ),
        WriteResult::Success
    );
    assert!(next_report(&mut model).is_none());
    model.set_time(100);
    let (reason, bytes) = next_report(&mut model).unwrap();
    assert_eq!(reason, 8);
    assert_eq!(decode_data(&bytes).unwrap(), Data::Integer(5));
    assert_eq!(
        model.update_local(&target, &Data::Integer(11)).unwrap(),
        WriteResult::Success
    );
    assert_eq!(next_report(&mut model).unwrap().0, 64);
}

#[test]
fn gi_uses_current_values_without_resetting_deadband() {
    let xml = source("dchg=\"true\"")
        .replace("bType=\"BOOLEAN\"", "bType=\"INT32\"")
        .replace("<Val>false</Val>", "<Val>0</Val>");
    let mut model = build(&xml);
    let target = spec(b"LLN0$ST$Mod$stVal");
    model.set_deadband(target.name, Some(10.0)).unwrap();
    assert_eq!(
        model.update_local(&target, &Data::Integer(5)).unwrap(),
        WriteResult::Success
    );
    assert!(next_report(&mut model).is_none());
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$RP$report01$GI",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    let (reason, bytes) = next_report(&mut model).unwrap();
    assert_eq!(reason, 4);
    assert_eq!(decode_data(&bytes).unwrap(), Data::Integer(5));
    assert_eq!(
        model.update_local(&target, &Data::Integer(11)).unwrap(),
        WriteResult::Success
    );
    let (reason, bytes) = next_report(&mut model).unwrap();
    assert_eq!(reason, 64);
    assert_eq!(decode_data(&bytes).unwrap(), Data::Integer(11));
}

#[test]
fn rejected_report_write_preserves_the_deadband_baseline() {
    let xml = source("dchg=\"true\"")
        .replace("bType=\"BOOLEAN\"", "bType=\"INT32\"")
        .replace("<Val>false</Val>", "<Val>0</Val>");
    let mut model = build(&xml);
    let target = spec(b"LLN0$ST$Mod$stVal");
    model.set_deadband(target.name, Some(10.0)).unwrap();
    assert_eq!(
        model.update_local(&target, &Data::Integer(5)).unwrap(),
        WriteResult::Success
    );
    assert!(next_report(&mut model).is_none());
    assert!(matches!(
        write(
            &mut model,
            AssociationId(OWNER.0 + 1),
            b"LLN0$RP$report01$RptEna",
            Data::Boolean(false),
        ),
        WriteResult::Failure(_),
    ));
    assert_eq!(
        model.update_local(&target, &Data::Integer(11)).unwrap(),
        WriteResult::Success
    );
    assert_eq!(next_report(&mut model).unwrap().0, 64);
}

#[test]
fn scl_model_enum_substitution_refusal_preserves_visible_value_report_and_log() {
    use openiec61850_mms::variable_access::{decode_read_response, encode_read_request};
    let xml = source("dchg=\"true\"")
        .replace("bType=\"BOOLEAN\"", "bType=\"Enum\" type=\"State\"")
        .replace("<Val>false</Val>", "<Val>off</Val>")
        .replace("</DataTypeTemplates>", r#"<EnumType id="State"><EnumVal ord="-3">off</EnumVal><EnumVal ord="7">on</EnumVal></EnumType></DataTypeTemplates>"#);
    let mut model = build(&xml);
    let target = spec(b"LLN0$ST$Mod$stVal");
    let mut request = Vec::new();
    encode_read_request(
        2,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![target.name]),
        },
        &mut request,
    )
    .unwrap();
    let check = |model: &mut FixedMmsModel, expected| {
        let reply = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_read_response(&reply).unwrap().1.results,
            [AccessResult::Success(Data::Integer(expected))]
        );
    };
    model
        .set_substitution(target.name, Some(&Data::Integer(7)))
        .unwrap();
    assert!(next_report(&mut model).is_some());
    let logged = model.journals[0].store.entries().count();
    assert_eq!(
        model.set_substitution(target.name, Some(&Data::Integer(6))),
        Err(FixedModelError::InvalidComponentSchema)
    );
    check(&mut model, 7);
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), logged);
    model.set_substitution(target.name, None).unwrap();
    check(&mut model, -3);
}

#[test]
fn substitution_hides_physical_updates_and_deadband_does_not_suppress_dupd() {
    let xml = source("dchg=\"true\" dupd=\"true\"")
        .replace("bType=\"BOOLEAN\"", "bType=\"INT32\"")
        .replace("<Val>false</Val>", "<Val>0</Val>");
    let mut model = build(&xml);
    let target = spec(b"LLN0$ST$Mod$stVal");
    model.set_deadband(target.name, Some(10.0)).unwrap();
    model.update_local(&target, &Data::Integer(5)).unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 16);
    model.update_local(&target, &Data::Integer(11)).unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 0x50);
    model
        .set_substitution(target.name, Some(&Data::Integer(50)))
        .unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 64);
    let count = model.journals[0].store.entries().count();
    model.update_local(&target, &Data::Integer(70)).unwrap();
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), count);
    model.set_substitution(target.name, None).unwrap();
    assert_eq!(next_report(&mut model).unwrap().0, 64);
}

#[test]
fn refused_substitution_clear_preserves_effective_value_and_observers_across_editions() {
    for (fixture, edition) in [
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed1.cid"),
            SclEdition::Edition1,
        ),
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_0.cid"),
            SclEdition::Edition2_0,
        ),
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid"),
            SclEdition::Edition2_1,
        ),
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_2.cid"),
            SclEdition::Edition2_2,
        ),
    ] {
        let xml = source_with_events(fixture, "dchg=\"true\" dupd=\"true\"")
            .replace("bType=\"BOOLEAN\"", "bType=\"INT32\"")
            .replace("<Val>false</Val>", "<Val>0</Val>");
        let mut model = build_with_edition(&xml, edition);
        let target = spec(b"LLN0$ST$Mod$stVal");
        model.set_deadband(target.name, Some(10.0)).unwrap();
        model
            .set_substitution(target.name, Some(&Data::Integer(50)))
            .unwrap();
        assert_eq!(next_report(&mut model).unwrap().0, 64);
        assert_eq!(model.journals[0].store.entries().count(), 1);
        model
            .update_batch(&[(target.clone(), Data::Integer(70))])
            .unwrap();
        assert!(next_report(&mut model).is_none());

        let metadata = spec(b"LLN0$LG$log$NewEntr");
        let AccessResult::Success(Data::OctetString(previous_entry)) = model.read_local(&metadata)
        else {
            panic!("journal entry ID");
        };
        let previous_entry = previous_entry.to_vec();
        model.set_utc_time([0, 0, 0, 0, 0, 0, 0, 0x60]);
        assert!(model.set_substitution(target.name, None).is_err());
        assert_eq!(
            model.read_local(&target),
            AccessResult::Success(Data::Integer(50))
        );
        assert_eq!(
            model.read_local(&metadata),
            AccessResult::Success(Data::OctetString(&previous_entry))
        );
        assert!(next_report(&mut model).is_none());
        assert_eq!(model.journals[0].store.entries().count(), 1);

        model.set_utc_time([0x65, 0, 0, 1, 0, 0, 0, 0]);
        model.set_substitution(target.name, None).unwrap();
        assert_eq!(
            model.read_local(&target),
            AccessResult::Success(Data::Integer(70))
        );
        let (reason, encoded) = next_report(&mut model).unwrap();
        assert_eq!(reason, 64);
        assert_eq!(decode_data(&encoded).unwrap(), Data::Integer(70));
        assert!(next_report(&mut model).is_none());
        assert_eq!(model.journals[0].store.entries().count(), 2);
        assert_ne!(
            model.read_local(&metadata),
            AccessResult::Success(Data::OctetString(&previous_entry))
        );
    }
}

#[test]
fn explicit_policy_overrides_scl_declaration() {
    let mut model = build(&source("dchg=\"true\""));
    let target = spec(b"LLN0$ST$Mod$stVal");
    model
        .set_attribute_triggers(
            &target,
            DataAttributeTriggers {
                data_update: true,
                ..Default::default()
            },
        )
        .unwrap();
    update(&mut model, false);
    assert_eq!(next_report(&mut model).unwrap().0, 16);
}

#[test]
fn gi_and_integrity_use_latest_values_even_with_all_declaration_triggers_disabled() {
    let mut model = build(&source(""));
    update(&mut model, true);
    assert!(next_report(&mut model).is_none());
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$RP$report01$GI",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    assert_eq!(next_report(&mut model).unwrap(), (4, vec![0x83, 1, 0xff]));
    let xml = source("")
        .replace(r#"indexed="true""#, r#"indexed="true" intgPd="5""#)
        .replace(r#"logEna="true""#, r#"logEna="true" intgPd="5""#)
        .replace("<TrgOps ", r#"<TrgOps period="true" "#);
    let mut model = build(&xml);
    model.poll_logs(0).unwrap();
    update(&mut model, true);
    assert!(next_report(&mut model).is_none());
    model.set_time(5);
    assert_eq!(next_report(&mut model).unwrap(), (8, vec![0x83, 1, 0xff]));
    model.poll_logs(5).unwrap();
    let entry = model.journals[0].store.entries().next().unwrap();
    assert_eq!(entry.reason, 8);
    let Data::Structure(fields) = decode_data(&entry.encoded_data).unwrap() else {
        panic!("entry")
    };
    assert_eq!(fields[1], Data::Boolean(true));
}

#[test]
fn remote_write_uses_the_same_update_policy_and_authorized_path() {
    let mut model = build(&source(r#"dupd="true""#));
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$ST$Mod$stVal",
            Data::Boolean(false)
        ),
        WriteResult::Success
    );
    assert_eq!(next_report(&mut model).unwrap().0, 16);
    assert_eq!(model.journals[0].store.entries().count(), 1);
}

#[test]
fn aggregate_deadband_retains_each_leaf_baseline_and_latest_wire_value() {
    fn contains_five(value: &Data<'_>) -> bool {
        match value {
            Data::Integer(5) => true,
            Data::Structure(fields) => fields.iter().any(contains_five),
            _ => false,
        }
    }
    {
        let xml = source(r#"dchg="true""#)
            .replace(r#"bType="BOOLEAN""#, r#"bType="INT32""#)
            .replace("<Val>false</Val>", "<Val>0</Val>")
            .replace(r#" daName="stVal""#, "")
            .replace(
                "</DOType>",
                r#"<DA name="qual" bType="Quality" fc="ST" qchg="true"/></DOType>"#,
            );
        let mut model = build(&xml);
        let target = spec(b"LLN0$ST$Mod$stVal");
        model.set_deadband(target.name, Some(10.0)).unwrap();
        model.update_local(&target, &Data::Integer(5)).unwrap();
        assert!(next_report(&mut model).is_none());
        model
            .update_local(
                &spec(b"LLN0$ST$Mod$qual"),
                &Data::BitString(BitString {
                    unused_bits: 3,
                    bytes: &[0x80, 0],
                }),
            )
            .unwrap();
        let (reason, bytes) = next_report(&mut model).unwrap();
        assert_eq!(reason, 0x20);
        let value = decode_data(&bytes).unwrap();
        assert!(contains_five(&value)); // wire uses 5; numeric event baseline remains 0
        model.update_local(&target, &Data::Integer(10)).unwrap();
        assert!(next_report(&mut model).is_none()); // equality with threshold is suppressed
        model.update_local(&target, &Data::Integer(11)).unwrap();
        assert_eq!(next_report(&mut model).unwrap().0, 0x40);
        model.update_local(&target, &Data::Integer(15)).unwrap();
        assert!(next_report(&mut model).is_none());
        model.set_deadband(target.name, None).unwrap();
        model.update_local(&target, &Data::Integer(16)).unwrap();
        assert_eq!(next_report(&mut model).unwrap().0, 0x40);
        assert_eq!(model.journals[0].store.entries().count(), 6);
    }
}

#[test]
fn whole_fc_deadband_projects_thresholds_into_nested_structure() {
    let xml = source(r#"dchg="true""#)
        .replace(r#"bType="BOOLEAN""#, r#"bType="INT32""#)
        .replace("<Val>false</Val>", "<Val>0</Val>");
    let mut model = build(&xml);
    let target = spec(b"LLN0$ST$Mod$stVal");
    model.set_deadband(target.name, Some(10.0)).unwrap();
    let encode = |n| {
        let mut bytes = Vec::new();
        encode_data(
            &Data::Structure(vec![Data::Structure(vec![Data::Integer(n)])]),
            &mut bytes,
        )
        .unwrap();
        bytes
    };
    let old = encode(0);
    let current = encode(5);
    let fc = spec(b"LLN0$ST");
    assert_eq!(model.report_baseline(&fc, &old, &current).unwrap(), old);
    let current = encode(11);
    assert_eq!(model.report_baseline(&fc, &old, &current).unwrap(), current);
}

fn settings_events() -> FixedMmsModel {
    settings_events_with_edition(
        include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid"),
        SclEdition::Edition2_1,
    )
}
fn settings_events_with_edition(fixture: &str, edition: SclEdition) -> FixedMmsModel {
    let xml = source_with_events(fixture, "")
        .replace("<DataSet name=", r#"<SettingControl numOfSGs="2" actSG="2"/><DataSet name="#)
        .replace(r#"<DO name="Mod" type="sps"/>"#,
            r#"<DO name="Mod" type="sps"/><DO name="Setting" type="setting"/>"#)
        .replace(r#"doName="Mod" daName="stVal" fc="ST""#,
            r#"doName="Setting" daName="setVal" fc="SG""#)
        .replace("</DataTypeTemplates>",
            r#"<DOType id="setting" cdc="ING"><DA name="setVal" bType="INT32" fc="SG" dchg="true" dupd="true"><Val sGroup="1">11</Val><Val sGroup="2">22</Val></DA></DOType></DataTypeTemplates>"#);
    build_with_edition(&xml, edition)
}
fn assert_setting_unchanged(model: &mut FixedMmsModel) {
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(22))
    );
    assert_eq!(
        model.read_setting(&spec(b"LLN0$SP$SGCB$ActSG"), OWNER),
        Some(AccessResult::Success(Data::Unsigned(2)))
    );
    assert_eq!(
        model.read_setting(&spec(b"LLN0$SP$SGCB$LActTm"), OWNER),
        Some(AccessResult::Success(Data::UtcTime(&[
            0, 0, 0, 0, 0, 0, 0, 0x60
        ])))
    );
    assert!(next_report(model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);
    assert_eq!(
        model.read_local(&spec(b"LLN0$LG$log$NewEntr")),
        AccessResult::Success(Data::OctetString(&[0; 8]))
    );
}

#[test]
fn late_setting_attachment_rolls_back_then_publishes_to_report_and_log() {
    use crate::{fixed_model::StaticSettingGroup, setting_group::SettingGroupLimits};

    let mut model = settings_events();
    let declarations: Vec<_> = model
        .variables
        .iter()
        .zip(&model.variable_types)
        .filter(|(variable, _)| {
            variable.item.starts_with(b"LLN0$SP$SGCB$")
                || variable.item == b"LLN0$SE$Setting$setVal"
        })
        .map(|(variable, kind)| (variable.clone(), kind.clone().unwrap()))
        .collect();
    model
        .remove_setting_groups(&[spec(b"LLN0$SP$SGCB").name])
        .unwrap();
    model.add_variables(declarations).unwrap();
    let bindings = [(
        "TestIEDLD0/LLN0$SG$Setting$setVal",
        "TestIEDLD0/LLN0$SE$Setting$setVal",
    )];
    let attach = |model: &mut FixedMmsModel| {
        model.apply_static_setting_groups(
            &[StaticSettingGroup {
                domain: b"TestIEDLD0",
                item: b"LLN0$SP$SGCB",
                active_group: 1,
                groups: &[&[&[0x85, 1, 11]], &[&[0x85, 1, 22]]],
                bindings: &bindings,
                limits: SettingGroupLimits::default(),
            }],
            vec![Box::new(|_: u16, _: &[Vec<u8>]| -> Result<(), u16> {
                panic!("attachment must not call the activation handler")
            })],
            4096,
        )
    };
    model.set_utc_time([0, 0, 0, 0, 0, 0, 0, 0x60]);
    assert!(attach(&mut model).is_err());
    assert!(model.settings.is_empty());
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(22))
    );
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 0);

    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    attach(&mut model).unwrap();
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(11))
    );
    assert_eq!(next_report(&mut model).unwrap().0, 0x50);
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 1);
}

#[test]
fn setting_activation_admission_failure_never_calls_application() {
    for missing_clock in [false, true] {
        let mut model = settings_events();
        model
            .set_setting_group_handler(
                b"TestIEDLD0",
                b"LLN0$SP$SGCB",
                Box::new(|_: u16, _: &[Vec<u8>]| -> Result<(), u16> {
                    panic!("application must not run before event admission")
                }),
            )
            .unwrap();
        if missing_clock {
            model.set_utc_time([0, 0, 0, 0, 0, 0, 0, 0x60]);
        } else {
            model.journals[0].store = LogStore::new(LogLimits {
                max_entries: 2,
                max_entry_octets: 1,
                max_total_octets: 1,
                max_query_entries: 2,
            })
            .unwrap();
        }
        assert!(
            model
                .write_setting(&spec(b"LLN0$SP$SGCB$ActSG"), &Data::Unsigned(1), OWNER)
                .unwrap()
                .is_err()
        );
        assert_setting_unchanged(&mut model);
    }
}

#[test]
fn setting_activation_refusal_rolls_back_and_retry_commits_once() {
    for (fixture, edition) in [
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed1.cid"),
            SclEdition::Edition1,
        ),
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_0.cid"),
            SclEdition::Edition2_0,
        ),
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid"),
            SclEdition::Edition2_1,
        ),
        (
            include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_2.cid"),
            SclEdition::Edition2_2,
        ),
    ] {
        check_activation_rollback(
            settings_events_with_edition(fixture, edition),
            edition != SclEdition::Edition1,
        );
    }
}

fn check_activation_rollback(mut model: FixedMmsModel, report_updates: bool) {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    model
        .set_setting_group_handler(
            b"TestIEDLD0",
            b"LLN0$SP$SGCB",
            Box::new(move |group: u16, values: &[Vec<u8>]| -> Result<(), u16> {
                assert_eq!(group, 1);
                assert_eq!(decode_data(&values[0]).unwrap(), Data::Integer(11));
                if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(1)
                } else {
                    Ok(())
                }
            }),
        )
        .unwrap();
    assert_eq!(
        write(&mut model, OWNER, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_setting_unchanged(&mut model);
    assert_eq!(
        write(&mut model, OWNER, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(11))
    );
    assert_eq!(
        model.read_setting(&spec(b"LLN0$SP$SGCB$ActSG"), OWNER),
        Some(AccessResult::Success(Data::Unsigned(1)))
    );
    assert_eq!(
        model.read_setting(&spec(b"LLN0$SP$SGCB$LActTm"), OWNER),
        Some(AccessResult::Success(Data::UtcTime(&[
            0x65, 0, 0, 0, 0, 0, 0, 0
        ])))
    );
    let changed_reason = if report_updates { 0x50 } else { 0x40 };
    assert_eq!(next_report(&mut model).unwrap().0, changed_reason);
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 1);
    assert_eq!(
        write(&mut model, OWNER, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        next_report(&mut model).map(|report| report.0),
        report_updates.then_some(0x10)
    );
    assert_eq!(model.journals[0].store.entries().count(), 2);
    for (item, value) in [
        (b"LLN0$SP$SGCB$EditSG".as_slice(), Data::Unsigned(1)),
        (b"LLN0$SE$Setting$setVal".as_slice(), Data::Integer(33)),
        (b"LLN0$SP$SGCB$CnfEdit".as_slice(), Data::Boolean(true)),
    ] {
        assert_eq!(write(&mut model, OWNER, item, value), WriteResult::Success);
    }
    let active_value = spec(b"LLN0$SG$Setting$setVal");
    assert_eq!(
        model.read_local(&active_value),
        AccessResult::Success(Data::Integer(11))
    );
    assert!(next_report(&mut model).is_none());
    assert_eq!(model.journals[0].store.entries().count(), 2);
    model
        .set_setting_group_handler(
            b"TestIEDLD0",
            b"LLN0$SP$SGCB",
            Box::new(|group: u16, values: &[Vec<u8>]| -> Result<(), u16> {
                assert_eq!(group, 1);
                assert_eq!(decode_data(&values[0]).unwrap(), Data::Integer(33));
                Ok(())
            }),
        )
        .unwrap();
    assert_eq!(
        write(&mut model, OWNER, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&active_value),
        AccessResult::Success(Data::Integer(33))
    );
    assert_eq!(next_report(&mut model).unwrap().0, changed_reason);
    assert_eq!(model.journals[0].store.entries().count(), 3);
}

#[test]
fn setting_edit_confirm_and_invalid_activation_do_not_emit_process_updates() {
    let mut model = settings_events();
    assert_eq!(
        write(&mut model, OWNER, b"LLN0$SP$SGCB$EditSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$SE$Setting$setVal",
            Data::Integer(33)
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            OWNER,
            b"LLN0$SP$SGCB$CnfEdit",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    model
        .set_setting_group_handler(
            b"TestIEDLD0",
            b"LLN0$SP$SGCB",
            Box::new(|_: u16, _: &[Vec<u8>]| -> Result<(), u16> {
                panic!("invalid group must not reach application")
            }),
        )
        .unwrap();
    for group in [0, 3, u64::from(u16::MAX) + 1] {
        assert_eq!(
            write(
                &mut model,
                OWNER,
                b"LLN0$SP$SGCB$ActSG",
                Data::Unsigned(group)
            ),
            WriteResult::Failure(11)
        );
    }
    assert_setting_unchanged(&mut model);
}
