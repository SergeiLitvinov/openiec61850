//! Second-pass type/path shape guards, including outer arrays hidden by the legacy last-count getter.
use super::*;
use crate::ied::scl_values::ProjectionStage;
fn reply_type(server: &mut MmsConnection<Pipe>, wire: &[u8], description: T) {
    let (id, _) = type_description::decode_request(wire, TypeLimits::default()).unwrap();
    let mut bytes = Vec::new();
    type_description::encode_response(
        id,
        &VariableAttributes {
            deletable: false,
            description,
        },
        TypeLimits::default(),
        &mut bytes,
    )
    .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&bytes)
        .unwrap();
}
fn kind(member: usize, nested: bool, changed: bool, missing: bool) -> T {
    if member == 0 {
        T::Structure(vec![TypeComponent {
            name: Some(if missing {
                b"other".to_vec()
            } else {
                b"stVal".to_vec()
            }),
            description: if changed { T::Integer(8) } else { T::Boolean },
        }])
    } else if nested {
        T::Array {
            count: if changed { 4 } else { 2 },
            element: Box::new(T::Array {
                count: 3,
                element: Box::new(T::Integer(32)),
            }),
        }
    } else {
        T::Array {
            count: if changed { 4 } else { 3 },
            element: Box::new(T::Integer(32)),
        }
    }
}
fn initial_directory(server: &mut MmsConnection<Pipe>, wire: &[u8], nested: bool) {
    let (id, _) = decode_get_named_variable_list_attributes_request(wire).unwrap();
    let mut members = members(false, false);
    if nested {
        members.variables[1].alternate_access = Some(AlternateAccess::Path(vec![
            crate::variable_access::AlternateAccessStep::Index(0),
            crate::variable_access::AlternateAccessStep::Index(1),
        ]));
    }
    let mut bytes = Vec::new();
    encode_get_named_variable_list_attributes_response_with_access(id, &members, &mut bytes)
        .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&bytes)
        .unwrap();
}
#[test]
fn changed_column_or_any_selected_array_bound_cannot_publish_partial_schemas() {
    for case in 0..4 {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut snapshot = client
            .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
            .unwrap();
        let wire = request(&mut snapshot, &mut client, &mut server);
        initial_directory(&mut server, &wire, case == 2);
        for member in 0..2 {
            let wire = request(&mut snapshot, &mut client, &mut server);
            reply_type(&mut server, &wire, kind(member, case == 2, false, false));
        }
        let changed_member = usize::from(case == 1 || case == 2);
        for member in 0..=changed_member {
            let wire = request(&mut snapshot, &mut client, &mut server);
            reply_type(
                &mut server,
                &wire,
                kind(
                    member,
                    case == 2,
                    member == changed_member && case != 3,
                    case == 3,
                ),
            );
        }
        for _ in 0..10000 {
            server.pump(context(), 1).unwrap();
            match snapshot.poll(&mut client, context(), 1) {
                Err(_) => break,
                Ok(DataSetSchemaEvent::Complete(_)) => panic!("stale schema escaped"),
                Ok(_) => {}
            }
        }
        let d = snapshot.diagnostic().unwrap();
        assert_eq!(d.stage, ProjectionStage::MemberTypeAfter);
        assert_eq!(d.detail.member, Some(changed_member));
        assert_eq!(
            d.reason,
            match case {
                0 => ProjectionReason::SchemaMismatch,
                3 => ProjectionReason::ComponentMissing,
                _ => ProjectionReason::ArrayCardinality,
            }
        );
        if case == 1 || case == 2 {
            assert_eq!(d.detail.expected_count, Some(if case == 2 { 2 } else { 3 }));
            assert_eq!(d.detail.observed_count, Some(4));
            assert_eq!(d.detail.selection, Some(0));
        }
        assert_eq!(client.state(), MmsClientState::Ready);
        assert!(snapshot.poll(&mut client, context(), 1).is_err());
    }
}
#[test]
fn original_stop_during_verification_discards_private_schemas() {
    for cancelled in [false, true] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut snapshot = client
            .begin_data_set_schema_snapshot(&data_set(), SchemaSnapshotLimits::default(), 70)
            .unwrap();
        let mut directories = 0;
        for _ in 0..3 {
            let wire = request(&mut snapshot, &mut client, &mut server);
            answer(&mut server, &wire, &mut directories, false, false);
        }
        let wire = request(&mut snapshot, &mut client, &mut server);
        assert!(type_description::decode_request(&wire, TypeLimits::default()).is_ok());
        let token = openiec61850_platform::CancellationToken::default();
        if cancelled {
            token.cancel();
        }
        let result = snapshot.poll(
            &mut client,
            OperationContext::new(100, &Clock, &token),
            if cancelled { 1 } else { 71 },
        );
        assert!(result.is_err());
        let d = snapshot.diagnostic().unwrap();
        assert_eq!(d.stage, ProjectionStage::MemberTypeAfter);
        assert_eq!(
            d.reason,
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
fn verification_preserves_the_exact_retained_schema_byte_budget() {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    // Canonical selected Boolean (2 bytes) + Integer32 (3 bytes), charged only once.
    let limits = SchemaSnapshotLimits {
        max_schema_octets: 5,
        ..SchemaSnapshotLimits::default()
    };
    let mut snapshot = client
        .begin_data_set_schema_snapshot(&data_set(), limits, 70)
        .unwrap();
    let observed = finish(&mut snapshot, &mut client, &mut server, false, false).unwrap();
    assert_eq!(observed.schemas(), &[T::Boolean, T::Integer(32)]);
}

#[path = "verify/negative.rs"]
mod negative;
