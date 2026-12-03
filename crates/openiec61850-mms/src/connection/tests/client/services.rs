use super::*;
use crate::client::ServiceResult;
use crate::file_service::*;
use crate::services::{
    NameListLimits, ObjectScope, decode_get_name_list_request, encode_get_name_list_response,
};
use crate::variable_access::*;
fn reply(
    client: &mut MmsClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    wire: &[u8],
) -> ServiceResult {
    server
        .runner_mut()
        .queue_data::<std::io::Error>(wire)
        .unwrap();
    let MmsClientEvent::Service { result, .. } = next(client, server).unwrap() else {
        panic!("service")
    };
    assert_eq!(client.state(), MmsClientState::Ready);
    result
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one association verifies owned results surviving later service families"
)]
fn discovery_data_set_and_file_results_survive_later_requests() {
    let (mut client, mut server, _) = pair();
    let limits = NameListLimits::default();
    let mut held = Vec::new();
    for kind in 0..4 {
        let id = match kind {
            0 => client.logical_devices(None, limits, 70),
            1 => client.logical_nodes(b"LD", Some(b"L0$x"), limits, 70),
            2 => client.variable_names(b"LD", None, limits, 70),
            _ => client.data_set_names(ObjectScope::AssociationSpecific, None, limits, 70),
        }
        .unwrap();
        let request = request(&mut client, &mut server);
        assert_eq!(decode_get_name_list_request(&request).unwrap().0, id);
        let mut wire = Vec::new();
        encode_get_name_list_response(id, &[b"L1$ST$x", b"L2$MX$y"], true, &mut wire).unwrap();
        held.push(reply(&mut client, &mut server, &wire));
    }
    let name = ObjectName::AssociationSpecific(b"set");
    let members = vec![VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LN$MX$array",
        },
        alternate_access: Some(AlternateAccess::Path(vec![
            AlternateAccessStep::Index(2),
            AlternateAccessStep::Component(b"value"),
        ])),
    }];
    let id = client
        .define_data_set(
            &NamedVariableListWithAccess {
                name,
                variables: members.clone(),
            },
            70,
        )
        .unwrap();
    let wire = request(&mut client, &mut server);
    assert_eq!(
        decode_define_named_variable_list_request_with_access(&wire)
            .unwrap()
            .1
            .variables,
        members
    );
    let mut wire = Vec::new();
    encode_define_named_variable_list_response(id, &mut wire);
    assert_eq!(
        reply(&mut client, &mut server, &wire),
        ServiceResult::DataSetDefined
    );
    let id = client.data_set_attributes(name, 70).unwrap();
    request(&mut client, &mut server);
    wire.clear();
    encode_get_named_variable_list_attributes_response_with_access(
        id,
        &NamedVariableListAttributesWithAccess {
            deletable: true,
            variables: members.clone(),
        },
        &mut wire,
    )
    .unwrap();
    let ServiceResult::DataSetAttributes(attributes) = reply(&mut client, &mut server, &wire)
    else {
        panic!("attributes")
    };
    let id = client
        .delete_data_sets(
            &DeleteNamedVariableListRequest {
                scope: DeleteScope::Specific,
                names: vec![name],
                domain: None,
            },
            70,
        )
        .unwrap();
    request(&mut client, &mut server);
    wire.clear();
    encode_delete_named_variable_list_response(
        id,
        DeleteNamedVariableListResponse {
            number_matched: 2,
            number_deleted: 1,
        },
        &mut wire,
    );
    assert_eq!(
        reply(&mut client, &mut server, &wire),
        ServiceResult::DataSetsDeleted(DeleteNamedVariableListResponse {
            number_matched: 2,
            number_deleted: 1
        })
    );
    let id = client
        .file_open(
            &FileName {
                components: vec![b"test.bin"],
            },
            0,
            FileLimits::default(),
            70,
        )
        .unwrap();
    request(&mut client, &mut server);
    wire.clear();
    encode_file_open_response(
        id,
        FileOpenResponse {
            frsm_id: 9,
            attributes: FileAttributes {
                size: 3,
                last_modified: Some(b"20260913000000Z"),
            },
        },
        &mut wire,
    );
    let opened = reply(&mut client, &mut server, &wire);
    let id = client.file_read(9, FileLimits::default(), 70).unwrap();
    request(&mut client, &mut server);
    wire.clear();
    encode_file_read_response(
        id,
        FileReadResponse {
            data: b"abc",
            more_follows: false,
        },
        &mut wire,
    );
    let chunk = reply(&mut client, &mut server, &wire);
    let id = client.file_close(9, 70).unwrap();
    request(&mut client, &mut server);
    wire.clear();
    encode_file_close_response(id, &mut wire);
    assert_eq!(
        reply(&mut client, &mut server, &wire),
        ServiceResult::FileClosed
    );
    assert_eq!(attributes.as_borrowed().variables, members);
    assert!(
        matches!(opened, ServiceResult::FileOpened(file) if file.frsm_id == 9 && file.last_modified.as_deref() == Some(b"20260913000000Z"))
    );
    assert_eq!(
        chunk,
        ServiceResult::FileRead {
            data: b"abc".to_vec(),
            more_follows: false
        }
    );
    assert!(
        matches!(&held[0], ServiceResult::LogicalDevices(page) if page.continue_after.as_deref() == Some(b"L2$MX$y"))
    );
    assert!(
        matches!(&held[1], ServiceResult::LogicalNodes(page) if page.logical_nodes == [b"L1", b"L2"])
    );
    close(&mut client, &mut server, false);
}

#[test]
fn owned_variable_types_correlate_and_survive_next_service() {
    use crate::variable_access::type_description::{
        self as types, TypeDescription as Type, TypeLimits, VariableAttributes,
    };
    let (mut client, mut server, _) = pair();
    let limits = TypeLimits::default();
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LN$ST$x",
    };
    let id = client.variable_attributes(name, limits, 70).unwrap();
    assert!(matches!(
        client.variable_attributes(name, limits, 70),
        Err(MmsClientError::Busy)
    ));
    let request = request(&mut client, &mut server);
    assert_eq!(types::decode_request(&request, limits).unwrap(), (id, name));
    let expected = VariableAttributes {
        deletable: false,
        description: Type::Array {
            count: 40,
            element: Box::new(Type::Integer(16)),
        },
    };
    let mut wire = Vec::new();
    types::encode_response(id, &expected, limits, &mut wire).unwrap();
    let result = reply(&mut client, &mut server, &wire);
    wire.fill(0);
    assert_eq!(result, ServiceResult::VariableAttributes(expected.clone()));
    client.identify(70).unwrap();
    super::request(&mut client, &mut server);
    assert_eq!(result, ServiceResult::VariableAttributes(expected));
}

#[test]
fn malformed_type_reply_fails_owned_connection() {
    use crate::variable_access::type_description::{
        self as types, TypeDescription as Type, TypeLimits, VariableAttributes,
    };
    let (mut client, mut server, _) = pair();
    let limits = TypeLimits::default();
    let id = client
        .variable_attributes(ObjectName::VmdSpecific(b"x"), limits, 70)
        .unwrap();
    request(&mut client, &mut server);
    let mut wire = Vec::new();
    types::encode_response(
        id,
        &VariableAttributes {
            deletable: false,
            description: Type::Boolean,
        },
        limits,
        &mut wire,
    )
    .unwrap();
    // Keep the outer BER envelope valid while making the nested Boolean type invalid.
    let last = wire.len() - 2;
    wire[last] = 0x85; // INTEGER with missing precision
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&wire)
        .unwrap();
    assert!(next(&mut client, &mut server).is_err());
    assert_eq!(client.state(), MmsClientState::Failed);
}
