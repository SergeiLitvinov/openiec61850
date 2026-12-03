//! Original named-root GO/MS fixtures over fragmented MMS, without fake RCB identities.
use super::*;
use crate::ied::{
    DataSetReference, IedClient, IedError,
    multicast_schema::*,
    schema_snapshot::SchemaSnapshotLimits,
    scl_values::{ProjectionReason as R, ProjectionStage as Stage},
};
use crate::variable_access::{
    decode_read_request, encode_read_response,
    type_description::{self, TypeComponent, TypeDescription as T, TypeLimits, VariableAttributes},
};

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    IdBefore,
    IdAfter,
    RevisionAfter,
    DataSetBefore,
    Missing,
    Duplicate,
    WrongType,
    SchemaChanged,
    MembersChanged,
}
fn reference(profile: MulticastControlProfile) -> MulticastControlReference {
    MulticastControlReference::new(profile, "LD", "LLN0", "tx").unwrap()
}
fn expected() -> MulticastSchemaExpectation {
    MulticastSchemaExpectation {
        data_set: DataSetReference::parse("LD/LLN0.set").unwrap(),
        identifier: "publisher".into(),
        configuration_revision: 7,
    }
}
fn root(profile: MulticastControlProfile, fault: Fault, after: bool) -> T {
    let name = match profile {
        MulticastControlProfile::Goose => b"GoID".as_slice(),
        MulticastControlProfile::MulticastSampledValues
        | MulticastControlProfile::MulticastSampledValuesSignedRevision => b"MsvID".as_slice(),
    };
    let field = |name: &[u8], description| TypeComponent {
        name: Some(name.to_vec()),
        description,
    };
    // Deliberately not identity/DataSet/revision order: no guessed offsets may pass.
    let mut fields = vec![
        field(b"ConfRev", T::Unsigned(32)),
        field(b"DatSet", T::VisibleString(-129)),
        field(name, T::VisibleString(-129)),
    ];
    if fault == Fault::Missing {
        fields.pop();
    }
    if fault == Fault::Duplicate {
        let placeholder = if name.len() == 4 {
            b"BaID".as_slice()
        } else {
            b"BadID".as_slice()
        };
        fields.push(field(placeholder, T::VisibleString(-129)));
    }
    if fault == Fault::WrongType {
        fields[0].description = T::Integer(32);
    }
    if fault == Fault::SchemaChanged && after {
        fields.reverse();
    }
    T::Structure(fields)
}
fn finish(
    operation: &mut MulticastSchemaSnapshot<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    profile: MulticastControlProfile,
    fault: Fault,
) -> Result<ObservedMulticastSchemas, IedError<std::io::Error>> {
    let mut type_reads = 0;
    let mut value_reads = 0;
    let mut directories = 0;
    for _ in 0..30000 {
        match operation.poll(client, context(), 1)? {
            MulticastSchemaEvent::Complete(observed) => {
                assert_eq!((type_reads, value_reads, directories), (2, 2, 2));
                return Ok(observed);
            }
            MulticastSchemaEvent::Progress | MulticastSchemaEvent::WouldBlock => {}
            MulticastSchemaEvent::InformationReport(_) => panic!("unexpected report"),
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            let mut bytes = Vec::new();
            if let Ok((id, name)) = type_description::decode_request(&wire, TypeLimits::default())
                && name == reference(profile).object_name()
            {
                type_reads += 1;
                type_description::encode_response(
                    id,
                    &VariableAttributes {
                        deletable: false,
                        description: root(profile, fault, type_reads == 2),
                    },
                    TypeLimits::default(),
                    &mut bytes,
                )
                .unwrap();
                if fault == Fault::Duplicate {
                    // Inject the forbidden duplicate after the encoder validated distinct names.
                    let (from, to) = match profile {
                        MulticastControlProfile::Goose => (b"BaID".as_slice(), b"GoID".as_slice()),
                        MulticastControlProfile::MulticastSampledValues
                        | MulticastControlProfile::MulticastSampledValuesSignedRevision => {
                            (b"BadID".as_slice(), b"MsvID".as_slice())
                        }
                    };
                    let position = bytes
                        .windows(from.len())
                        .position(|part| part == from)
                        .unwrap();
                    bytes[position..position + from.len()].copy_from_slice(to);
                }
            } else if let Ok((id, request)) = decode_read_request(&wire) {
                assert_eq!(
                    request.variables,
                    VariableAccess::ListOfVariables(vec![reference(profile).object_name()])
                );
                value_reads += 1;
                let id_bad = (fault == Fault::IdBefore && value_reads == 1)
                    || (fault == Fault::IdAfter && value_reads == 2);
                let values = vec![
                    Data::Unsigned(if fault == Fault::RevisionAfter && value_reads == 2 {
                        8
                    } else {
                        7
                    }),
                    Data::VisibleString(if fault == Fault::DataSetBefore {
                        b"LD/LLN0$other"
                    } else {
                        b"LD/LLN0$set"
                    }),
                    Data::VisibleString(if id_bad { b"different" } else { b"publisher" }),
                ];
                encode_read_response(
                    id,
                    &crate::variable_access::ReadResponse {
                        results: vec![AccessResult::Success(Data::Structure(values))],
                    },
                    &mut bytes,
                )
                .unwrap();
            } else {
                super::schema_snapshot::answer(
                    server,
                    &wire,
                    &mut directories,
                    fault == Fault::MembersChanged,
                    false,
                );
                continue;
            }
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&bytes)
                .unwrap();
        }
    }
    panic!("multicast observation completion");
}
#[test]
fn both_profiles_observe_named_fields_and_complete_bracketed_schemas_without_writes() {
    for profile in [
        MulticastControlProfile::Goose,
        MulticastControlProfile::MulticastSampledValues,
    ] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let writes = stats.writes.get();
        let mut operation = client
            .begin_multicast_schema_snapshot(
                &reference(profile),
                &expected(),
                SchemaSnapshotLimits::default(),
                70,
            )
            .unwrap();
        assert_eq!(stats.writes.get(), writes);
        let (mms, _foreign_server, _) = pair();
        let mut foreign = IedClient::from_mms(mms, VariableAccessLimits::default());
        assert!(operation.poll(&mut foreign, context(), 1).is_err());
        assert_eq!(operation.diagnostic().unwrap().reason, R::ForeignClient);
        assert!(operation.abandon(&mut foreign).is_err());
        let observed = finish(
            &mut operation,
            &mut client,
            &mut server,
            profile,
            Fault::None,
        )
        .unwrap();
        assert_eq!(observed.reference(), &reference(profile));
        assert_eq!(observed.binding().identifier(), "publisher");
        assert_eq!(observed.binding().data_set(), "LD/LLN0$set");
        assert_eq!(observed.binding().configuration_revision(), 7);
        assert_eq!(
            observed.data_set_schemas().schemas(),
            &[T::Boolean, T::Integer(32)]
        );
        assert!(observed.matches_client(&client));
        assert!(!observed.matches_client(&foreign));
        assert!(operation.poll(&mut client, context(), 1).is_err());
        let (replacement, _replacement_server, _) = pair();
        *client.mms_mut() = replacement;
        assert!(!observed.matches_client(&client));
    }
}
#[test]
fn missing_duplicate_mutated_or_mismatched_metadata_never_publish_partial_observations() {
    for profile in [
        MulticastControlProfile::Goose,
        MulticastControlProfile::MulticastSampledValues,
    ] {
        for (fault, reason, stage) in [
            (
                Fault::IdBefore,
                R::ControlIdentityMismatch,
                Stage::ControlValuesBefore,
            ),
            (
                Fault::IdAfter,
                R::ControlIdentityMismatch,
                Stage::ControlValuesAfter,
            ),
            (
                Fault::RevisionAfter,
                R::RevisionMismatch,
                Stage::ControlValuesAfter,
            ),
            (
                Fault::DataSetBefore,
                R::DataSetMismatch,
                Stage::ControlValuesBefore,
            ),
            (Fault::Missing, R::Unsupported, Stage::ControlTypeBefore),
            (
                Fault::Duplicate,
                R::ComponentAmbiguous,
                Stage::ControlTypeBefore,
            ),
            (Fault::WrongType, R::Unsupported, Stage::ControlTypeBefore),
            (
                Fault::SchemaChanged,
                R::SchemaMismatch,
                Stage::ControlTypeAfter,
            ),
            (
                Fault::MembersChanged,
                R::MemberMismatch,
                Stage::MembersAfter,
            ),
        ] {
            let (mms, mut server, _) = pair();
            let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
            let mut operation = client
                .begin_multicast_schema_snapshot(
                    &reference(profile),
                    &expected(),
                    SchemaSnapshotLimits::default(),
                    70,
                )
                .unwrap();
            assert!(finish(&mut operation, &mut client, &mut server, profile, fault).is_err());
            let diagnostic = operation.diagnostic().unwrap();
            assert_eq!((diagnostic.reason, diagnostic.stage), (reason, stage));
            if fault == Fault::Duplicate {
                assert_ne!(client.state(), MmsClientState::Ready);
            } else {
                assert_eq!(client.state(), MmsClientState::Ready);
            }
            assert!(operation.poll(&mut client, context(), 1).is_err());
        }
    }
}
#[test]
fn admission_quota_and_stop_refusals_preserve_source_boundaries() {
    let profile = MulticastControlProfile::Goose;
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut unsupported = expected();
    unsupported.data_set = DataSetReference::parse("@local").unwrap();
    assert!(
        client
            .begin_multicast_schema_snapshot(
                &reference(profile),
                &unsupported,
                SchemaSnapshotLimits::default(),
                70
            )
            .is_err()
    );
    assert_eq!(client.state(), MmsClientState::Ready);
    let mut operation = client
        .begin_multicast_schema_snapshot(
            &reference(profile),
            &expected(),
            SchemaSnapshotLimits {
                max_schema_octets: 1,
                ..SchemaSnapshotLimits::default()
            },
            70,
        )
        .unwrap();
    assert!(
        finish(
            &mut operation,
            &mut client,
            &mut server,
            profile,
            Fault::None
        )
        .is_err()
    );
    assert_eq!(operation.diagnostic().unwrap().reason, R::Quota);
    let mut operation = client
        .begin_multicast_schema_snapshot(
            &reference(profile),
            &expected(),
            SchemaSnapshotLimits::default(),
            70,
        )
        .unwrap();
    assert!(operation.poll(&mut client, context(), 71).is_err());
    assert_eq!(operation.diagnostic().unwrap().reason, R::Deadline);
    assert_ne!(client.state(), MmsClientState::Ready);
}
