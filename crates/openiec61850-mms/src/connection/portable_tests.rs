//! Owned MMS exchange using only core/alloc transport contracts, also in no_std tests.
use super::*;
use crate::{
    BitString, InitiateRequest,
    client::{MmsClient, MmsClientEvent, MmsClientState},
    runner::{OwnedData, ReadResult},
    server::ServerPolicy,
    stack::MmsStackConfig,
    variable_access::{
        AccessResult, ObjectName, ReadRequest, ReadResponse, VariableAccess, VariableAccessLimits,
        decode_read_request, encode_read_response,
    },
};
use alloc::{collections::VecDeque, rc::Rc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    convert::Infallible,
};
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_platform::{
    Cancellation, MonotonicClock, NeverCancel, ReceiveStatus, TransmitStatus,
};
use openiec61850_presentation::{ContextResult, ContextResultKind};

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
struct Stop;
impl Cancellation for Stop {
    fn is_cancelled(&self) -> bool {
        true
    }
}
fn context() -> OperationContext<'static> {
    OperationContext::new(100, &Clock, &NeverCancel)
}
struct Pipe {
    input: Rc<RefCell<VecDeque<u8>>>,
    output: Rc<RefCell<VecDeque<u8>>>,
    drops: Rc<Cell<usize>>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}
impl ByteStream for Pipe {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Infallible> {
        let mut input = self.input.borrow_mut();
        let count = input.len().min(output.len()).min(3);
        for byte in &mut output[..count] {
            *byte = input.pop_front().unwrap();
        }
        Ok(if count == 0 {
            ReceiveStatus::WouldBlock
        } else {
            ReceiveStatus::Data(count)
        })
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Infallible> {
        let count = input.len().min(2);
        self.output.borrow_mut().extend(&input[..count]);
        Ok(TransmitStatus::Data(count))
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
fn pair() -> (MmsClient<Pipe>, MmsConnection<Pipe>, Rc<Cell<usize>>) {
    let client_input = Rc::new(RefCell::new(VecDeque::new()));
    let server_input = Rc::new(RefCell::new(VecDeque::new()));
    let drops = Rc::new(Cell::new(0));
    let client_stream = Pipe {
        input: client_input.clone(),
        output: server_input.clone(),
        drops: drops.clone(),
    };
    let server_stream = Pipe {
        input: server_input,
        output: client_input,
        drops: Rc::new(Cell::new(0)),
    };
    let bits = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };
    let config = MmsStackConfig::default();
    let runner = config
        .unsecured_initiator::<Infallible>(
            1,
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 1,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            80,
        )
        .unwrap();
    let mut client = MmsClient::new(
        MmsClientConnect::new(client_stream, runner, ClientConnectOptions::default(), 80).unwrap(),
    );
    let runner = config
        .responder::<Infallible>(
            2,
            ServerPolicy {
                max_confirmed_pdu_size: 4096,
                local_detail_called: None,
                max_outstanding_calling: 1,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: bits,
                services_supported: bits,
            },
        )
        .unwrap();
    let mut server = MmsConnection::new(server_stream, runner);
    for _ in 0..10000 {
        if matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Associated
        ) {
            assert_eq!(client.state(), MmsClientState::Ready);
            return (client, server, drops);
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
        ) {
            let app = ObjectIdentifier::new(vec![1, 0, 9506, 2, 3]).unwrap();
            let results = [1, 3].map(|_| ContextResult {
                result: ContextResultKind::Acceptance,
                transfer_syntax: Some(ObjectIdentifier::new(vec![2, 1, 1]).unwrap()),
                provider_reason: None,
            });
            server
                .respond_association(
                    None,
                    None,
                    &results,
                    AssociateResponse {
                        application_context: &app,
                        result: AssociateResult::Accepted,
                        diagnostic: AssociateDiagnostic::User(0),
                        responding: None,
                        authentication: None,
                        application_context_names: &[],
                        implementation_information: None,
                        user_information: &[],
                    },
                )
                .unwrap();
        }
    }
    panic!("portable association did not complete");
}
fn read() -> ReadRequest<'static> {
    ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(b"value")]),
    }
}
#[test]
fn portable_owned_exchange_preserves_fragmented_read_correlation_and_busy_guard() {
    let (mut client, mut server, drops) = pair();
    let id = client
        .read(&read(), VariableAccessLimits::default(), 70)
        .unwrap();
    assert!(
        client
            .read(&read(), VariableAccessLimits::default(), 70)
            .is_err()
    );
    let mut responded = false;
    for _ in 0..10000 {
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            let (request_id, request) = decode_read_request(&wire).unwrap();
            assert_eq!(request_id, id);
            assert_eq!(request.variables, read().variables);
            let mut encoded = Vec::new();
            encode_read_response(
                id,
                &ReadResponse {
                    results: vec![AccessResult::Success(crate::data::Data::Boolean(true))],
                },
                &mut encoded,
            )
            .unwrap();
            server
                .runner_mut()
                .queue_data::<Infallible>(&encoded)
                .unwrap();
            assert!(!responded);
            responded = true;
        }
        if let MmsClientEvent::Read { invoke_id, results } = client.poll(context(), 1).unwrap() {
            assert!(responded);
            assert_eq!(invoke_id, id);
            assert_eq!(results, vec![ReadResult::Success(OwnedData::Boolean(true))]);
            assert_eq!(client.state(), MmsClientState::Ready);
            assert_eq!(drops.get(), 0);
            return;
        }
    }
    panic!("portable Read did not complete");
}
#[test]
fn portable_owned_deadline_and_cooperative_cancel_dispose_transport() {
    for cancel in [false, true] {
        let (mut client, _server, drops) = pair();
        client
            .read(&read(), VariableAccessLimits::default(), 70)
            .unwrap();
        let result = if cancel {
            client.poll(OperationContext::new(100, &Clock, &Stop), 1)
        } else {
            client.poll(context(), 70)
        };
        assert!(result.is_err());
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(drops.get(), 1);
        client.disconnect();
        assert_eq!(drops.get(), 1);
    }
}

#[test]
fn portable_ied_reference_read_preserves_wire_mapping_and_correlation() {
    let (client, mut server, drops) = pair();
    let mut client = crate::IedClient::from_mms(client, VariableAccessLimits::default());
    let reference = crate::data_reference::DataReference::parse(
        "LD/LLN0.Mod.stVal",
        "ST".parse().unwrap(),
        255,
    )
    .unwrap();
    let id = client.read_value(&reference, 70).unwrap();
    for _ in 0..10000 {
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            let (request_id, request) = decode_read_request(&wire).unwrap();
            assert_eq!(request_id, id);
            assert_eq!(
                request.variables,
                VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$ST$Mod$stVal",
                }])
            );
            let mut encoded = Vec::new();
            encode_read_response(
                id,
                &ReadResponse {
                    results: vec![AccessResult::Success(crate::data::Data::Boolean(true))],
                },
                &mut encoded,
            )
            .unwrap();
            server
                .runner_mut()
                .queue_data::<Infallible>(&encoded)
                .unwrap();
        }
        if let MmsClientEvent::Read { invoke_id, results } = client.poll(context(), 1).unwrap() {
            assert_eq!(invoke_id, id);
            assert_eq!(results, vec![ReadResult::Success(OwnedData::Boolean(true))]);
            assert_eq!(client.state(), MmsClientState::Ready);
            assert_eq!(drops.get(), 0);
            return;
        }
    }
    panic!("portable IED Read did not complete");
}
#[test]
fn portable_ied_control_identity_rejects_other_client_without_touching_either() {
    let (first, _server, drops) = pair();
    let (second, _other_server, other_drops) = pair();
    let mut first = crate::IedClient::from_mms(first, VariableAccessLimits::default());
    let mut second = crate::IedClient::from_mms(second, VariableAccessLimits::default());
    let mut operation = first.begin_control_open("LD/LLN0.Mod", 70).unwrap();
    assert!(operation.poll(&mut second, context(), 1).is_err());
    assert!(operation.abandon(&mut second).is_err());
    assert_eq!(first.state(), MmsClientState::Busy);
    assert_eq!(second.state(), MmsClientState::Ready);
    assert_eq!((drops.get(), other_drops.get()), (0, 0));
    operation.abandon(&mut first).unwrap();
    operation.abandon(&mut first).unwrap();
    assert_eq!(drops.get(), 1);
    assert_eq!(other_drops.get(), 0);
}
#[test]
fn portable_ied_future_drop_disarms_caller_wake_and_disposes_once() {
    use core::{
        future::Future,
        task::{Context, Waker},
    };
    struct Wake {
        arms: usize,
        disarms: usize,
    }
    impl crate::ied::asynchronous::IedWake<Pipe> for Wake {
        fn arm(&mut self, _stream: Option<&Pipe>, _waker: &Waker, deadline: u64) {
            assert!(deadline <= 100);
            self.arms += 1;
        }
        fn disarm(&mut self) {
            self.disarms += 1;
        }
    }
    let (client, _server, drops) = pair();
    let mut client = crate::IedClient::from_mms(client, VariableAccessLimits::default());
    let reference = crate::data_reference::DataReference::parse(
        "LD/LLN0.Mod.stVal",
        "ST".parse().unwrap(),
        255,
    )
    .unwrap();
    let mut wake = Wake {
        arms: 0,
        disarms: 0,
    };
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = core::pin::pin!(adapter.read_value(&reference, context()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
    }
    assert!(wake.arms > 0);
    assert_eq!(wake.disarms, 1);
    assert_eq!(drops.get(), 1);
    client.disconnect();
    assert_eq!(drops.get(), 1);
}

#[test]
fn selected_write_shape_refusal_preserves_ready_queue_transport_and_next_id() {
    use crate::{
        data::Data,
        variable_access::{AlternateAccess, VariableSpecification, WriteRequest},
    };
    let (mut client, _server, drops) = pair();
    let request = WriteRequest {
        variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
            name: ObjectName::VmdSpecific(b"value"),
            alternate_access: Some(AlternateAccess::IndexRange {
                low_index: 0,
                number_of_elements: 2,
            }),
        }]),
        values: vec![Data::Array(vec![Data::Integer(9)])],
    };
    assert!(matches!(
        client.write(&request, VariableAccessLimits::default(), 70),
        Err(crate::client::MmsClientError::Protocol(
            crate::runner::MmsRunnerError::VariableAccess(
                crate::variable_access::VariableAccessError::WriteSelectionShapeMismatch {
                    member: 0
                }
            )
        ))
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert!(matches!(
        client.poll(context(), 1).unwrap(),
        MmsClientEvent::WouldBlock
    ));
    assert_eq!(drops.get(), 0);
    assert_eq!(
        client
            .read(
                &ReadRequest {
                    specification_with_result: false,
                    variables: VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(
                        b"value"
                    )])
                },
                VariableAccessLimits::default(),
                70
            )
            .unwrap(),
        1
    );
    client.disconnect();
    assert_eq!(drops.get(), 1);
}
