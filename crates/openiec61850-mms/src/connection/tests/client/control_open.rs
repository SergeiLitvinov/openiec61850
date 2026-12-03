//! Fragmented metadata lookup and ownership regressions, not normative acceptance.
use super::*;
use crate::ied::{IedClient, blocking::IedError, control::ControlOpenEvent as Event};
use crate::variable_access::type_description::{
    self, TypeDescription, TypeLimits, VariableAttributes,
};

#[test]
fn control_lookup_reads_exact_online_model_and_metadata_then_reserves_original_client() {
    for model in 1..=4 {
        let (mms, mut server, counters) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let writes = counters.writes.get();
        let mut lookup = client.begin_control_open("LD/XCBR1.Pos", 70).unwrap();
        assert_eq!(lookup.initial_invoke_id(), 1);
        assert_eq!(counters.writes.get(), writes);
        let mut replies = 0;
        let state = loop {
            if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
                let mut response = Vec::new();
                if replies == 0 {
                    let (id, req) = decode_read_request(&wire).unwrap();
                    assert_eq!(id, 1);
                    assert_eq!(
                        req.variables,
                        VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id: b"XCBR1$CF$Pos$ctlModel"
                        }])
                    );
                    response = read_response(id, vec![AccessResult::Success(Data::Integer(model))]);
                } else {
                    assert_eq!(replies, 1);
                    let (id, name) =
                        type_description::decode_request(&wire, TypeLimits::default()).unwrap();
                    assert_eq!(id, 2);
                    assert_eq!(
                        name,
                        ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id: b"XCBR1$CO$Pos$Oper"
                        }
                    );
                    type_description::encode_response(
                        id,
                        &VariableAttributes {
                            deletable: false,
                            description: TypeDescription::Boolean,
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
                replies += 1;
            }
            match lookup.poll(&mut client, context(), 1).unwrap() {
                Event::Complete(state) => break state,
                Event::Progress | Event::WouldBlock => {}
                Event::InformationReport(_) => panic!("unexpected report"),
            }
        };
        assert_eq!(replies, 2);
        assert!(client.has_suspended_control());
        assert!(!state.pending());
        assert!(client.begin_control_open("LD/XCBR1.Pos", 70).is_err());
        assert!(lookup.poll(&mut client, context(), 1).is_err());
        lookup.abandon(&mut client).unwrap();
        assert_eq!(counters.drops.get(), 0);
        // Reuse the same state through the existing blocking session, without I/O.
        let mut adapter = client.blocking();
        let control = adapter.resume_control(state).unwrap();
        assert!(!control.pending());
        drop(control);
        drop(adapter);
        assert!(!client.has_suspended_control());
        assert_eq!(counters.drops.get(), 0);
    }
}

#[test]
fn unsupported_control_lookup_model_preserves_association_without_metadata_or_commands() {
    let (mms, mut server, counters) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut lookup = client.begin_control_open("LD/XCBR1.Pos", 70).unwrap();
    for _ in 0..10000 {
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            let (id, _) = decode_read_request(&wire).unwrap();
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&read_response(
                    id,
                    vec![AccessResult::Success(Data::Integer(0))],
                ))
                .unwrap();
        }
        match lookup.poll(&mut client, context(), 1) {
            Err(IedError::Invalid(_)) => {
                assert_eq!(client.state(), MmsClientState::Ready);
                assert!(!client.has_suspended_control());
                assert_eq!(counters.drops.get(), 0);
                return;
            }
            Ok(Event::Progress | Event::WouldBlock) => {}
            _ => panic!("unexpected lookup outcome"),
        }
    }
    panic!("missing model rejection");
}

#[test]
fn control_lookup_rejects_wrong_client_and_retains_original_deadline() {
    let (mms, _, counters) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let (other, _, other_counters) = pair();
    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
    let mut lookup = client.begin_control_open("LD/XCBR1.Pos", 70).unwrap();
    assert!(lookup.poll(&mut other, context(), 1).is_err());
    assert!(lookup.abandon(&mut other).is_err());
    assert_eq!(other_counters.drops.get(), 0);
    assert!(lookup.poll(&mut client, context(), 71).is_err());
    assert_eq!(counters.drops.get(), 1);
    assert!(!client.has_suspended_control());
    lookup.abandon(&mut client).unwrap();
    assert_eq!(counters.drops.get(), 1);
}
