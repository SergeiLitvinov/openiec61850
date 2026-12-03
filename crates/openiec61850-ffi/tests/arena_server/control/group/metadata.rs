//! Real CO container schemas, explicit disclosure and mixed-profile refusal.
use super::*;
use openiec61850_mms::variable_access::type_description::{self, TypeDescription, TypeLimits};
#[test]
fn original_container_metadata_requires_explicit_permission_and_does_not_actuate() {
    let (mut runtime, mut group) = fixture(3);
    let mut actuator = GroupActuator::default();
    let p = policy(&mut actuator);
    for item in [b"PCSWI1$CO$Pos".as_slice(), b"PCSWI1$CO$Pos2"] {
        let mut request = Vec::new();
        type_description::encode_request(
            31,
            ObjectName::DomainSpecific {
                domain_id: b"GRID",
                item_id: item,
            },
            TypeLimits::default(),
            &mut request,
        )
        .unwrap();
        let refused = group.handle(&mut runtime, p, 1, &request, 4096);
        assert_eq!((refused.0, refused.1, refused.2), (6, 999, 999));
        assert!(refused.3.iter().all(|b| *b == 0xaa));
        let read = OpenIec61850ArenaServerControlGroupPolicy {
            permissions: 16,
            operate: None,
            ..p
        };
        let reply = group.handle(&mut runtime, read, 1, &request, 4096);
        assert_eq!((reply.0, reply.1), (0, 1));
        let (id, attributes) =
            type_description::decode_response(&reply.3[..reply.2], TypeLimits::default()).unwrap();
        assert_eq!(id, 31);
        assert!(!attributes.deletable);
        let TypeDescription::Structure(fields) = attributes.description else {
            panic!("source CO structure")
        };
        assert_eq!(fields.len(), 4);
        let short = group.handle(&mut runtime, read, 1, &request, 0);
        assert_eq!(short.0, 4);
        assert_eq!((short.1, short.2), (999, 999));
    }
    assert_eq!(actuator.calls, 0);
    group.clear();
    runtime.clear();
}
#[test]
fn mixed_process_control_batches_are_refused_before_any_callback_or_output() {
    let (mut runtime, mut group) = fixture(3);
    let mut actuator = GroupActuator::default();
    let p = policy(&mut actuator);
    let single = request(3, b"Oper", 1, false);
    let decoded = openiec61850_mms::server::decode_server_request(
        &single,
        &openiec61850_mms::server::ServerServiceLimits::default(),
    )
    .unwrap();
    let openiec61850_mms::runner::BorrowedMmsRequest::Write(w) = decoded.value else {
        panic!("fixture command")
    };
    let value = w.values.iter().next().unwrap();
    let values = [value, value];
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"PCSWI1$CO$Pos$Oper",
        },
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"PCSWI1$ST$Pos$stVal",
        },
    ];
    let mut encoded = [0; 2048];
    let size = encode_write_request_into(
        2,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut encoded,
    )
    .unwrap();
    let reply = group.handle(&mut runtime, p, 1, &encoded[..size], 4096);
    assert_eq!((reply.0, reply.1, reply.2), (6, 999, 999));
    assert!(reply.3.iter().all(|b| *b == 0xaa));
    assert_eq!(actuator.calls, 0);
    assert_eq!(group.state(0, association()).kind, 0);
    assert_eq!(group.state(1, association()).kind, 0);
    group.clear();
    runtime.clear();
}
