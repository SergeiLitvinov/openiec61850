//! Original fragmented MMS fixtures; no report identity or remote snapshot token is fabricated.
use super::*;
use crate::ied::{
    DataSetReference, IedClient, IedError,
    schema_snapshot::{
        DataSetSchemaEvent, DataSetSchemaSnapshot, ObservedDataSetSchemas, SchemaSnapshotLimits,
    },
    scl_values::ProjectionReason,
};
use crate::variable_access::{
    AlternateAccess, NamedVariableListAttributesWithAccess, VariableSpecification,
    decode_get_named_variable_list_attributes_request,
    encode_get_named_variable_list_attributes_response_with_access,
    type_description::{self, TypeComponent, TypeDescription as T, TypeLimits, VariableAttributes},
};

fn data_set() -> DataSetReference {
    DataSetReference::parse("LD/LLN0.set").unwrap()
}
fn members(reversed: bool, unsupported: bool) -> NamedVariableListAttributesWithAccess<'static> {
    let mut variables = vec![
        VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$ST$Mod",
            },
            alternate_access: Some(AlternateAccess::Component(b"stVal")),
        },
        VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$MX$Samples",
            },
            alternate_access: Some(if unsupported {
                AlternateAccess::AllElements
            } else {
                AlternateAccess::Index(1)
            }),
        },
    ];
    if reversed {
        variables.reverse();
    }
    NamedVariableListAttributesWithAccess {
        deletable: false,
        variables,
    }
}
pub(super) fn answer(
    server: &mut MmsConnection<Pipe>,
    wire: &[u8],
    directories: &mut usize,
    changed: bool,
    unsupported: bool,
) {
    let mut response = Vec::new();
    if let Ok((id, name)) = decode_get_named_variable_list_attributes_request(wire) {
        assert_eq!(name, data_set().object_name());
        *directories += 1;
        encode_get_named_variable_list_attributes_response_with_access(
            id,
            &members(changed && *directories == 2, unsupported),
            &mut response,
        )
        .unwrap();
    } else {
        let (id, name) = type_description::decode_request(wire, TypeLimits::default()).unwrap();
        let description = match name {
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$ST$Mod",
            } => T::Structure(vec![TypeComponent {
                name: Some(b"stVal".to_vec()),
                description: T::Boolean,
            }]),
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$MX$Samples",
            } => T::Array {
                count: 3,
                element: Box::new(T::Integer(32)),
            },
            _ => panic!("unexpected type query"),
        };
        type_description::encode_response(
            id,
            &VariableAttributes {
                deletable: false,
                description,
            },
            TypeLimits::default(),
            &mut response,
        )
        .unwrap();
    }
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&response)
        .unwrap();
}
fn finish(
    snapshot: &mut DataSetSchemaSnapshot<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    changed: bool,
    unsupported: bool,
) -> Result<ObservedDataSetSchemas, IedError<std::io::Error>> {
    let mut directories = 0;
    for _ in 0..20000 {
        match snapshot.poll(client, context(), 1)? {
            DataSetSchemaEvent::Complete(observed) => {
                assert_eq!(directories, 2);
                return Ok(observed);
            }
            DataSetSchemaEvent::Progress | DataSetSchemaEvent::WouldBlock => {}
            DataSetSchemaEvent::InformationReport(_) => panic!("unexpected report"),
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            answer(server, &wire, &mut directories, changed, unsupported);
        }
    }
    panic!("schema snapshot completion");
}
#[test]
fn ordered_selected_schemas_are_historical_and_bound_to_original_association() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = stats.writes.get();
    let mut snapshot = client
        .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
        .unwrap();
    assert_eq!(stats.writes.get(), writes);
    let (other, _, _) = pair();
    let mut foreign = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(snapshot.poll(&mut foreign, context(), 1).is_err());
    assert_eq!(
        snapshot.diagnostic().unwrap().reason,
        ProjectionReason::ForeignClient
    );
    assert!(snapshot.abandon(&mut foreign).is_err());
    assert_eq!(foreign.state(), MmsClientState::Ready);
    let observed = finish(&mut snapshot, &mut client, &mut server, false, false).unwrap();
    assert_eq!(observed.schemas(), &[T::Boolean, T::Integer(32)]);
    assert_eq!(observed.directory().as_borrowed(), members(false, false));
    assert_eq!(observed.indexed_array_count(0), None);
    assert_eq!(observed.indexed_array_count(1), Some(3));
    assert_eq!(observed.indexed_array_count(2), None);
    assert_eq!(observed.data_set(), &data_set());
    assert!(observed.matches_client(&client));
    assert!(!observed.matches_client(&foreign));
    assert!(snapshot.poll(&mut client, context(), 1).is_err());
    // Retain the IED owner while replacing only the underlying MMS association.
    let (replacement, _replacement_server, _) = pair();
    *client.mms_mut() = replacement;
    assert_eq!(client.state(), MmsClientState::Ready);
    assert!(!observed.matches_client(&client));
    client.disconnect();
    assert!(!observed.matches_client(&client));
    assert_eq!(observed.schemas().len(), 2);
}

fn request(
    snapshot: &mut DataSetSchemaSnapshot<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            snapshot.poll(client, context(), 1).unwrap(),
            DataSetSchemaEvent::Progress | DataSetSchemaEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            return wire;
        }
    }
    panic!("snapshot request");
}

#[test]
fn deadline_and_cancellation_discard_partial_schemas_without_renewing_deadline() {
    use openiec61850_platform::{Cancellation, OperationContext};
    struct Cancel;
    impl Cancellation for Cancel {
        fn is_cancelled(&self) -> bool {
            true
        }
    }
    for cancelled in [false, true] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut snapshot = client
            .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
            .unwrap();
        let mut directories = 0;
        // Complete the first directory and first type. The second type is pending.
        for _ in 0..2 {
            let wire = request(&mut snapshot, &mut client, &mut server);
            answer(&mut server, &wire, &mut directories, false, false);
        }
        let wire = request(&mut snapshot, &mut client, &mut server);
        assert!(type_description::decode_request(&wire, TypeLimits::default()).is_ok());
        let result = if cancelled {
            snapshot.poll(&mut client, OperationContext::new(100, &Clock, &Cancel), 1)
        } else {
            // Caller context's later deadline must not replace the original 70.
            snapshot.poll(&mut client, context(), 71)
        };
        assert!(result.is_err());
        assert_eq!(
            snapshot.diagnostic().unwrap().reason,
            if cancelled {
                ProjectionReason::Cancelled
            } else {
                ProjectionReason::Deadline
            }
        );
        assert_eq!(stats.drops.get(), 1);
        assert!(snapshot.poll(&mut client, context(), 1).is_err());
    }
}

#[test]
fn replaced_pending_association_is_refused_without_disconnecting_replacement() {
    let (mms, _server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut snapshot = client
        .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
        .unwrap();
    let (replacement, _replacement_server, _) = pair();
    *client.mms_mut() = replacement;
    assert!(snapshot.poll(&mut client, context(), 1).is_err());
    assert_eq!(
        snapshot.diagnostic().unwrap().reason,
        ProjectionReason::ForeignClient
    );
    assert!(snapshot.abandon(&mut client).is_err());
    assert_eq!(client.state(), MmsClientState::Ready);
}

#[test]
fn remote_negative_preserves_ready_but_wrong_response_disposes_association() {
    use crate::error_pdu::{ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error};
    for malformed in [false, true] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut snapshot = client
            .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
            .unwrap();
        let wire = request(&mut snapshot, &mut client, &mut server);
        let (id, _) = decode_get_named_variable_list_attributes_request(&wire).unwrap();
        let mut bytes = Vec::new();
        if malformed {
            type_description::encode_response(
                id,
                &VariableAttributes {
                    deletable: false,
                    description: T::Boolean,
                },
                TypeLimits::default(),
                &mut bytes,
            )
            .unwrap();
        } else {
            encode_confirmed_error(
                ConfirmedErrorPdu {
                    invoke_id: id,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass { class: 7, value: 3 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                &mut bytes,
            )
            .unwrap();
        }
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&bytes)
            .unwrap();
        for _ in 0..10000 {
            server.pump(context(), 1).unwrap();
            if let Err(error) = snapshot.poll(&mut client, context(), 1) {
                if malformed {
                    assert_eq!(stats.drops.get(), 1);
                } else {
                    assert!(matches!(error, IedError::Negative(_)));
                    assert_eq!(client.state(), MmsClientState::Ready);
                    assert_eq!(stats.drops.get(), 0);
                }
                break;
            }
        }
        assert!(snapshot.diagnostic().is_some());
    }
}
#[test]
fn changed_membership_unsupported_selection_and_aggregate_quotas_publish_nothing() {
    for (changed, unsupported, limits, expected) in [
        (
            true,
            false,
            SchemaSnapshotLimits::default(),
            ProjectionReason::MemberMismatch,
        ),
        (
            false,
            true,
            SchemaSnapshotLimits::default(),
            ProjectionReason::Unsupported,
        ),
        (
            false,
            false,
            SchemaSnapshotLimits {
                max_members: 1,
                ..SchemaSnapshotLimits::default()
            },
            ProjectionReason::Quota,
        ),
        (
            false,
            false,
            SchemaSnapshotLimits {
                max_directory_octets: 1,
                ..SchemaSnapshotLimits::default()
            },
            ProjectionReason::Quota,
        ),
        (
            false,
            false,
            SchemaSnapshotLimits {
                max_schema_octets: 2,
                ..SchemaSnapshotLimits::default()
            },
            ProjectionReason::Quota,
        ),
    ] {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut snapshot = client
            .begin_data_set_schema_snapshot(&data_set(), limits, 70)
            .unwrap();
        assert!(
            finish(
                &mut snapshot,
                &mut client,
                &mut server,
                changed,
                unsupported
            )
            .is_err()
        );
        assert_eq!(snapshot.diagnostic().unwrap().reason, expected);
        assert_eq!(client.state(), MmsClientState::Ready);
        assert!(snapshot.poll(&mut client, context(), 1).is_err());
    }
}
#[test]
fn invalid_limits_and_busy_admission_do_not_replace_original_request() {
    let (mms, _, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = stats.writes.get();
    assert!(
        client
            .begin_data_set_schema_snapshot(
                &data_set(),
                SchemaSnapshotLimits {
                    max_members: 0,
                    ..SchemaSnapshotLimits::default()
                },
                70
            )
            .is_err()
    );
    let mut snapshot = client
        .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
        .unwrap();
    assert!(
        client
            .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
            .is_err()
    );
    assert_eq!(stats.writes.get(), writes);
    snapshot.abandon(&mut client).unwrap();
    assert_ne!(client.state(), MmsClientState::Ready);
}

#[path = "schema_snapshot/verify.rs"]
mod verify;
