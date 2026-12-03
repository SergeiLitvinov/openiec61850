//! Original SGCB queue and status validation regressions; not normative acceptance.
use super::*;
use crate::{
    ied::{
        IedClient,
        blocking::IedError,
        settings::{SettingGroupCommand as Command, SettingGroupReference, SettingGroupStatus},
    },
    runner::{OwnedData, ReadResult},
};

fn fields() -> Vec<ReadResult> {
    [
        OwnedData::Unsigned(2),
        OwnedData::Unsigned(1),
        OwnedData::Unsigned(0),
        OwnedData::Boolean(false),
        OwnedData::UtcTime(vec![0; 8]),
    ]
    .into_iter()
    .map(ReadResult::Success)
    .collect()
}

#[test]
fn status_rejects_counts_types_ranges_and_preserves_access_codes() {
    let status = SettingGroupStatus::from_results::<()>(fields(), false).unwrap();
    assert_eq!(
        (
            status.number_of_groups,
            status.active_group,
            status.edit_group
        ),
        (2, 1, 0)
    );
    assert_eq!(status.reservation_seconds, None);
    let mut reserved = fields();
    reserved.push(ReadResult::Success(OwnedData::Unsigned(60)));
    assert_eq!(
        SettingGroupStatus::from_results::<()>(reserved.clone(), true)
            .unwrap()
            .reservation_seconds,
        Some(60)
    );
    assert!(SettingGroupStatus::from_results::<()>(reserved, false).is_err());
    assert!(SettingGroupStatus::from_results::<()>(fields(), true).is_err());
    for (index, value) in [
        (0, OwnedData::Unsigned(0)),
        (1, OwnedData::Unsigned(0)),
        (1, OwnedData::Unsigned(3)),
        (2, OwnedData::Unsigned(3)),
        (0, OwnedData::Unsigned(u64::from(u32::MAX) + 1)),
        (0, OwnedData::Integer(2)),
        (3, OwnedData::Unsigned(0)),
        (4, OwnedData::UtcTime(vec![0; 7])),
        (4, OwnedData::BinaryTime(vec![0; 6])),
    ] {
        let mut malformed = fields();
        malformed[index] = ReadResult::Success(value);
        assert!(SettingGroupStatus::from_results::<()>(malformed, false).is_err());
    }
    let mut denied = fields();
    denied[2] = ReadResult::Failure(3);
    assert!(matches!(
        SettingGroupStatus::from_results::<()>(denied, false),
        Err(IedError::Access(3))
    ));
}

#[test]
fn sgcb_queue_is_nonblocking_correlated_and_commands_are_explicit() {
    let (client, mut server, stats) = pair();
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let reference = SettingGroupReference::parse("LD0/LLN0.SGCB").unwrap();
    let writes = stats.writes.get();
    assert!(
        client
            .begin_setting_group_command(&reference, Command::Activate(0), 70)
            .is_err()
    );
    assert!(
        client
            .begin_setting_group_command(&reference, Command::SelectEdit(0), 70)
            .is_err()
    );
    let id = client
        .begin_setting_group_read(&reference, true, 70)
        .unwrap();
    assert_eq!(id, 1);
    assert_eq!(stats.writes.get(), writes);
    assert!(matches!(
        client.begin_setting_group_command(&reference, Command::CancelEdit, 70),
        Err(IedError::Client(MmsClientError::Busy))
    ));
    let wire = request(client.mms_mut(), &mut server);
    let (wire_id, read) = decode_read_request(&wire).unwrap();
    assert_eq!(wire_id, id);
    let expected = ["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"];
    let VariableAccess::ListOfVariables(variables) = read.variables else {
        panic!("explicit fields")
    };
    assert_eq!(variables.len(), expected.len());
    for (variable, field) in variables.iter().zip(expected) {
        assert_eq!(
            *variable,
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: format!("LLN0$SP$SGCB${field}").as_bytes(),
            }
        );
    }
    let response = read_response(
        id,
        vec![
            AccessResult::Success(Data::Unsigned(2)),
            AccessResult::Success(Data::Unsigned(1)),
            AccessResult::Success(Data::Unsigned(0)),
            AccessResult::Success(Data::Boolean(false)),
            AccessResult::Success(Data::UtcTime(&[0; 8])),
            AccessResult::Success(Data::Unsigned(60)),
        ],
    );
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&response)
        .unwrap();
    let MmsClientEvent::Read { invoke_id, results } = next(client.mms_mut(), &mut server).unwrap()
    else {
        panic!("Read completion")
    };
    assert_eq!(invoke_id, id);
    assert_eq!(
        SettingGroupStatus::from_results::<()>(results, true)
            .unwrap()
            .reservation_seconds,
        Some(60)
    );
    for (command, field, data) in [
        (Command::SelectEdit(2), "EditSG", Data::Unsigned(2)),
        (Command::ConfirmEdit, "CnfEdit", Data::Boolean(true)),
        (Command::Activate(2), "ActSG", Data::Unsigned(2)),
        (Command::CancelEdit, "EditSG", Data::Unsigned(0)),
    ] {
        let writes = stats.writes.get();
        let id = client
            .begin_setting_group_command(&reference, command, 70)
            .unwrap();
        assert_eq!(stats.writes.get(), writes);
        let wire = request(client.mms_mut(), &mut server);
        let (wire_id, write) = decode_write_request(&wire).unwrap();
        assert_eq!(wire_id, id);
        assert_eq!(write.values, vec![data]);
        assert_eq!(
            write.variables,
            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: format!("LLN0$SP$SGCB${field}").as_bytes(),
            }])
        );
        let mut response = Vec::new();
        encode_write_response(id, &[WriteResult::Success], &mut response);
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&response)
            .unwrap();
        assert!(
            matches!(next(client.mms_mut(), &mut server).unwrap(), MmsClientEvent::Write { invoke_id, .. } if invoke_id == id)
        );
    }
}

#[test]
fn sgcb_optional_field_obeys_application_request_budget() {
    let (client, _, stats) = pair();
    let mut client = IedClient::from_mms(
        client,
        VariableAccessLimits {
            max_items: 5,
            ..VariableAccessLimits::default()
        },
    );
    let reference = SettingGroupReference::parse("LD0/LLN0.SGCB").unwrap();
    let writes = stats.writes.get();
    assert!(
        client
            .begin_setting_group_read(&reference, true, 70)
            .is_err()
    );
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(
        client
            .begin_setting_group_read(&reference, false, 70)
            .unwrap(),
        1
    );
    assert_eq!(stats.writes.get(), writes);
}
