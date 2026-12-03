//! Original runtime regressions; these are not normative SCL conformance fixtures.
use super::*;
use crate::scl_model::{SclBuildLimits, SclServerSelection, fixed_model_from_document};
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};

pub(crate) fn configured() -> FixedMmsModel {
    configured_with_setting(
        "<DA name=\"setVal\" bType=\"INT32\" fc=\"SG\"><Val sGroup=\"1\">11</Val><Val sGroup=\"2\">22</Val></DA>",
    )
}

fn setting_document(setting: &str) -> String {
    include_str!("../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("<DataSet name=", "<SettingControl numOfSGs=\"2\" actSG=\"2\"/><Log name=\"eventsLog\"/><LogControl name=\"log\" datSet=\"events\" logName=\"eventsLog\" logEna=\"true\"><TrgOps dchg=\"true\"/></LogControl><DataSet name=")
        .replace("<DO name=\"Mod\" type=\"sps\"/>", "<DO name=\"Mod\" type=\"sps\"/><DO name=\"Setting\" type=\"setting\"/>")
        .replace("</DataTypeTemplates>", &format!("<DOType id=\"setting\" cdc=\"ING\">{setting}</DOType></DataTypeTemplates>"))
}

fn configured_with_setting(setting: &str) -> FixedMmsModel {
    let xml = setting_document(setting);
    configured_from_document(&xml)
}

fn configured_from_document(xml: &str) -> FixedMmsModel {
    let mut model = fixed_model_from_document(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"test",
        b"runtime",
        b"1",
        SclBuildLimits::default(),
    )
    .expect("configured model");
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model
}

#[test]
fn scl_model_selected_setting_edit_commits_only_the_addressed_element() {
    use openiec61850_mms::{
        caller_ied::settings::CallerSettingValueClass::{Committed, Editing},
        ied::DataSelection,
        variable_access::{
            decode_read_response, decode_write_response, encode_read_request, encode_write_request,
        },
    };
    use openiec61850_scl::instance_model::{PathComponent, generate};

    let setting = r#"<DA name="setVal" bType="Enum" type="Level" fc="SG" count="2"><Val sGroup="1">low</Val><Val sGroup="2">mid</Val></DA>"#;
    let xml = setting_document(setting).replace("</DataTypeTemplates>",
        r#"<EnumType id="Level"><EnumVal ord="11">low</EnumVal><EnumVal ord="22">mid</EnumVal><EnumVal ord="55">high</EnumVal></EnumType></DataTypeTemplates>"#);
    let instances = generate(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let select = |index, class| {
        DataSelection::from_scl_setting(
            &instances,
            0,
            "Setting",
            &[PathComponent {
                name: "setVal".into(),
                index: Some(index),
            }],
            class,
        )
        .unwrap()
    };
    let edit = select(1, Editing);
    let committed = [select(0, Committed), select(1, Committed)];
    let mut model = configured_from_document(&xml);
    let owner = AssociationId(7);
    let observer = AssociationId(8);
    let write_edit = |model: &mut FixedMmsModel, client, ordinal| {
        let mut request = Vec::new();
        encode_write_request(
            2,
            &WriteRequest {
                variables: VariableAccess::ListOfVariableSpecifications(vec![edit.specification()]),
                values: vec![Data::Integer(ordinal)],
            },
            &mut request,
        )
        .unwrap();
        let reply = model.dispatch_association(&request, client).unwrap();
        decode_write_response(&reply).unwrap().1
    };
    let check_active = |model: &mut FixedMmsModel, expected: [i64; 2]| {
        let mut request = Vec::new();
        encode_read_request(
            3,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariableSpecifications(
                    committed.iter().map(DataSelection::specification).collect(),
                ),
            },
            &mut request,
        )
        .unwrap();
        let reply = model.dispatch_association(&request, observer).unwrap();
        assert_eq!(
            decode_read_response(&reply).unwrap().1.results,
            expected.map(|v| AccessResult::Success(Data::Integer(v)))
        );
    };
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$EditSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        write_edit(&mut model, observer, 33),
        [WriteResult::Failure(OBJECT_ACCESS_DENIED)]
    );
    assert_eq!(write_edit(&mut model, owner, 55), [WriteResult::Success]);
    assert_eq!(
        write_edit(&mut model, owner, 33),
        [WriteResult::Failure(11)]
    );
    check_active(&mut model, [22, 22]);
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$SP$SGCB$CnfEdit",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    check_active(&mut model, [22, 22]);
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    check_active(&mut model, [11, 55]);
}

#[test]
fn scl_model_setting_control_applies_declared_edit_deadline() {
    let xml =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd")
            .replace(r#"revision="A""#, r#"revision="B""#)
            .replace("actSG=\"2\"", "resvTms=\"+3\"");
    let mut model = fixed_model_from_document(
        xml.as_bytes(),
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        b"test",
        b"runtime",
        b"1",
        SclBuildLimits::default(),
    )
    .unwrap();
    let field = |item| VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: item,
        },
        alternate_access: None,
    };
    let owner = AssociationId(1);
    let select = field(b"LLN0$SP$SGCB$EditSG");
    let remaining = field(b"LLN0$SP$SGCB$ResvTms");
    assert_eq!(
        model
            .write_remote(&select, &Data::Unsigned(2), owner)
            .unwrap(),
        WriteResult::Success
    );
    for (now, seconds, group) in [(0, 3, 2), (2999, 1, 2), (3000, 0, 0)] {
        model.set_time(now);
        assert_eq!(
            model.read_specification_for(&remaining, owner),
            AccessResult::Success(Data::Unsigned(seconds))
        );
        assert_eq!(
            model.read_specification_for(&select, owner),
            AccessResult::Success(Data::Unsigned(group))
        );
    }
}

#[test]
fn setting_all_elements_validates_the_entire_candidate_before_staging() {
    let mut model = configured_with_setting(
        "<DA name=\"setVal\" bType=\"INT32\" fc=\"SG\" count=\"2\"><Val sGroup=\"1\">11</Val><Val sGroup=\"2\">22</Val></DA>",
    );
    let owner = AssociationId(7);
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$EditSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    let selected = VariableSpecification {
        alternate_access: Some(AlternateAccess::AllElements),
        ..spec(b"LLN0$SE$Setting$setVal")
    };
    let active = spec(b"LLN0$SG$Setting$setVal");
    let previous_active = AccessResult::Success(Data::Array(vec![Data::Integer(22); 2]));
    let observer = AssociationId(8);
    let initial = AccessResult::Success(Data::Array(vec![Data::Integer(11); 2]));
    assert_eq!(model.read_specification_for(&selected, owner), initial);
    let invalid = Data::Array(vec![Data::Integer(44), Data::Boolean(true)]);
    assert!(matches!(
        model.write_remote(&selected, &invalid, owner).unwrap(),
        WriteResult::Failure(_)
    ));
    assert_eq!(model.read_specification_for(&selected, owner), initial);
    let valid = Data::Array(vec![Data::Integer(44), Data::Integer(55)]);
    assert_eq!(
        model.write_remote(&selected, &valid, owner).unwrap(),
        WriteResult::Success
    );
    assert_eq!(
        model.read_specification_for(&selected, owner),
        AccessResult::Success(valid.clone())
    );
    assert_eq!(
        model.read_specification_for(&selected, observer),
        AccessResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.write_remote(&selected, &invalid, observer).unwrap(),
        WriteResult::Failure(OBJECT_ACCESS_DENIED)
    );
    assert_eq!(
        model.read_specification_for(&active, observer),
        previous_active
    );
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$SP$SGCB$CnfEdit",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    assert_eq!(
        model.read_specification_for(&active, observer),
        previous_active
    );
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        model.read_specification_for(&active, observer),
        AccessResult::Success(valid.clone())
    );
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$EditSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        model
            .write_remote(&selected, &Data::Array(vec![Data::Integer(99); 2]), owner)
            .unwrap(),
        WriteResult::Success
    );
    model.disconnect(owner);
    assert_eq!(
        write(
            &mut model,
            observer,
            b"LLN0$SP$SGCB$EditSG",
            Data::Unsigned(1)
        ),
        WriteResult::Success
    );
    assert_eq!(
        model.read_specification_for(&selected, observer),
        AccessResult::Success(valid)
    );
}

#[cfg(feature = "std")]
pub(crate) fn reattached_setting_model() -> FixedMmsModel {
    reattached_setting_model_with_limits(crate::setting_group::SettingGroupLimits::default())
}

#[cfg(feature = "std")]
fn reattached_setting_model_with_limits(
    limits: crate::setting_group::SettingGroupLimits,
) -> FixedMmsModel {
    use crate::fixed_model::StaticSettingGroup;
    let mut model = configured();
    let declarations = model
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
    model
        .apply_static_setting_groups(
            &[StaticSettingGroup {
                domain: b"TestIEDLD0",
                item: b"LLN0$SP$SGCB",
                active_group: 2,
                bindings: &[(
                    "TestIEDLD0/LLN0$SG$Setting$setVal",
                    "TestIEDLD0/LLN0$SE$Setting$setVal",
                )],
                groups: &[&[&[0x85, 1, 11]], &[&[0x85, 1, 23]]],
                limits,
            }],
            vec![Box::new(|_: u16, _: &[Vec<u8>]| Ok::<(), u16>(()))],
            4096,
        )
        .unwrap();
    model
}
#[cfg(feature = "std")]
#[test]
fn confirm_reports_quota_refusal_separately_from_ownership() {
    let mut model =
        reattached_setting_model_with_limits(crate::setting_group::SettingGroupLimits {
            max_value_octets: 4,
            max_total_octets: 6,
            ..Default::default()
        });
    let owner = AssociationId(1);
    let select = b"LLN0$SP$SGCB$EditSG";
    let setting = b"LLN0$SE$Setting$setVal";
    let confirm = b"LLN0$SP$SGCB$CnfEdit";
    assert_eq!(
        write(&mut model, owner, select, Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, owner, setting, Data::Integer(256)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, owner, setting, Data::Integer(32_768)),
        WriteResult::Failure(11)
    );
    assert_eq!(
        write(&mut model, AssociationId(2), confirm, Data::Boolean(true)),
        WriteResult::Failure(3)
    );
    assert_eq!(
        write(&mut model, owner, confirm, Data::Boolean(true)),
        WriteResult::Failure(2)
    );
    assert_eq!(
        write(&mut model, owner, setting, Data::Integer(33)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, owner, confirm, Data::Boolean(true)),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, owner, confirm, Data::Boolean(true)),
        WriteResult::Failure(3)
    );
}
pub(super) fn spec(item: &[u8]) -> VariableSpecification<'_> {
    VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: item,
        },
        alternate_access: None,
    }
}
pub(super) fn write(
    model: &mut FixedMmsModel,
    owner: AssociationId,
    item: &[u8],
    value: Data<'_>,
) -> WriteResult {
    let mut request = Vec::new();
    openiec61850_mms::variable_access::encode_write_request(
        1,
        &WriteRequest {
            variables: VariableAccess::ListOfVariables(vec![spec(item).name]),
            values: vec![value],
        },
        &mut request,
    )
    .expect("write encoding");
    let response = model
        .dispatch_association(&request, owner)
        .expect("write dispatch");
    openiec61850_mms::variable_access::decode_write_response(&response)
        .expect("write response")
        .1[0]
}
#[test]
fn scl_setting_groups_activate_and_keep_edits_private_until_confirmation() {
    let mut model = configured();
    let owner = AssociationId(1);
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(22))
    );
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$EditSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$SE$Setting$setVal",
            Data::Integer(33)
        ),
        WriteResult::Success
    );
    assert_ne!(
        write(
            &mut model,
            AssociationId(2),
            b"LLN0$SE$Setting$setVal",
            Data::Integer(44)
        ),
        WriteResult::Success
    );
    for (association, error) in [(owner, 11), (AssociationId(2), 3)] {
        assert_eq!(
            write(
                &mut model,
                association,
                b"LLN0$SP$SGCB$EditSG",
                Data::Unsigned(255),
            ),
            WriteResult::Failure(error)
        );
    }
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(22))
    );
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$SP$SGCB$CnfEdit",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(&mut model, owner, b"LLN0$SP$SGCB$ActSG", Data::Unsigned(1)),
        WriteResult::Success
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$SG$Setting$setVal")),
        AccessResult::Success(Data::Integer(33))
    );
}
#[test]
fn scl_log_control_records_changes_and_preserves_history_when_disabled() {
    let mut model = configured();
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model.poll_logs(1).expect("initial sample");
    assert_eq!(
        model
            .update_local(&spec(b"LLN0$ST$Mod$stVal"), &Data::Boolean(true))
            .unwrap(),
        WriteResult::Success
    );
    model.poll_logs(2).expect("changed sample");
    let id = model.read_local(&spec(b"LLN0$LG$log$NewEntr"));
    let AccessResult::Success(Data::OctetString(id)) = id else {
        panic!("entry identifier")
    };
    let id = id.to_vec();
    assert_ne!(id, vec![0; 8]);
    assert_eq!(
        write(
            &mut model,
            AssociationId(1),
            b"LLN0$LG$log$LogEna",
            Data::Boolean(false)
        ),
        WriteResult::Success
    );
    model
        .update_local(&spec(b"LLN0$ST$Mod$stVal"), &Data::Boolean(false))
        .unwrap();
    model.poll_logs(3).expect("disabled sample");
    assert_eq!(
        model.read_local(&spec(b"LLN0$LG$log$NewEntr")),
        AccessResult::Success(Data::OctetString(&id))
    );
}
#[test]
fn buffered_reservation_expires_without_a_write_request() {
    use crate::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut model = configured();
    model
        .add_report_control(
            b"TestIEDLD0",
            b"LLN0$BR$buffered",
            ReportConfig {
                report_id: "buffered".into(),
                data_set: "TestIEDLD0/LLN0$events".into(),
                class: ReportClass::Buffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::none(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    let owner = AssociationId(1);
    model
        .set_report_peer(owner, b"authenticated client", &[127, 0, 0, 1])
        .unwrap();
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$BR$buffered$ResvTms",
            Data::Integer(1)
        ),
        WriteResult::Success
    );
    model.disconnect(owner);
    model.set_time(999);
    assert_eq!(
        model.read_local(&spec(b"LLN0$BR$buffered$ResvTms")),
        AccessResult::Success(Data::Integer(1))
    );
    model.set_time(1000);
    assert_eq!(
        model.read_local(&spec(b"LLN0$BR$buffered$ResvTms")),
        AccessResult::Success(Data::Integer(0))
    );
    assert_eq!(
        model.read_local(&spec(b"LLN0$BR$buffered$Owner")),
        AccessResult::Success(Data::OctetString(&[]))
    );
}

#[test]
fn report_queue_failure_rolls_back_value_and_pending_events() {
    use crate::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    let mut model = configured();
    model
        .add_report_control(
            b"TestIEDLD0",
            b"LLN0$RP$limited",
            ReportConfig {
                report_id: "limited".into(),
                data_set: "TestIEDLD0/LLN0$events".into(),
                class: ReportClass::Unbuffered,
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits {
                max_pending_events: 1,
                ..ReportLimits::default()
            },
        )
        .unwrap();
    let owner = AssociationId(1);
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$RP$limited$Resv",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    assert_eq!(
        write(
            &mut model,
            owner,
            b"LLN0$RP$limited$RptEna",
            Data::Boolean(true)
        ),
        WriteResult::Success
    );
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    let variable = spec(b"LLN0$ST$Mod$stVal");
    assert_eq!(
        model.update_local(&variable, &Data::Boolean(true)).unwrap(),
        WriteResult::Success
    );
    assert!(
        model
            .update_local(&variable, &Data::Boolean(false))
            .is_err()
    );
    assert_eq!(
        model.read_local(&variable),
        AccessResult::Success(Data::Boolean(true))
    );
    assert!(
        model
            .poll_report(owner, 1, 65000, |_, _| true)
            .unwrap()
            .is_some()
    );
    model.report_queued(owner);
    assert_eq!(
        model
            .update_local(&variable, &Data::Boolean(false))
            .unwrap(),
        WriteResult::Success
    );
}
