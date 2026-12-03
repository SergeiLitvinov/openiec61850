//! Local shared-model TCP regression, not independent interoperability evidence.
//! Standard baseline: ISO 9506-1/-2:2003 Ed.2;
//! IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: `PROVISIONAL`.

use super::tests::{Clock, initiator, initiator_with_detail, model, responder};
use crate::authorization::{
    AuthenticationEvidence, AuthorizationDecision, AuthorizationDenyReason, AuthorizationPolicy,
    AuthorizationRequest, AuthorizationSubject, AuthorizedService,
};
use crate::fixed_model::FixedMmsModel;
use crate::report_control::AssociationId;
use alloc::vec;
use core::convert::Infallible;
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::connection::{
    MmsAcceptError, MmsAcceptStatus, MmsPumpStatus, StdMmsConnection, StdMmsListener,
};
use openiec61850_mms::data::Data;
use openiec61850_mms::runner::{MmsEvent, OwnedData, ReadResult};
use openiec61850_mms::variable_access::{
    ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
};
use openiec61850_platform::{
    AdmissionController, AdmissionError, AdmissionLimits, NeverCancel, OperationContext, TcpError,
};
use openiec61850_presentation::{ContextResult, ContextResultKind};
use std::thread;
use std::time::{Duration, Instant};

// Caller-declared accounting reservation, not a measured heap footprint.
const RESERVED_OCTETS: usize = 8 * 1024 * 1024;
const VARIABLE: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD0",
    item_id: b"LLN0$ST$Mod$stVal",
};

struct Pair {
    client: StdMmsConnection,
    server: StdMmsConnection,
    association: AssociationId,
}

// Explicit local test policy: all associations may read, only association 1 writes.
// No principal or authentication evidence is manufactured for plaintext peers.
struct TestPolicy;
impl AuthorizationPolicy for TestPolicy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        if request.service == AuthorizedService::Read
            || (request.service == AuthorizedService::Write
                && request.subject.association == AssociationId(1))
        {
            AuthorizationDecision::Permit
        } else {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        }
    }
}

fn context() -> OperationContext<'static> {
    static CLOCK: Clock = Clock;
    static CANCEL: NeverCancel = NeverCancel;
    OperationContext::new(100, &CLOCK, &CANCEL)
}

fn connect(listener: &StdMmsListener) -> StdMmsConnection {
    let mut runner = initiator();
    runner.begin::<TcpError>(None, None, Some(8)).unwrap();
    StdMmsConnection::connect(listener.local_address().unwrap(), context(), runner).unwrap()
}

fn pair(listener: &StdMmsListener, admission: &AdmissionController, association: u64) -> Pair {
    accept_pair(listener, admission, association, connect(listener))
}

fn accept_pair(
    listener: &StdMmsListener,
    admission: &AdmissionController,
    association: u64,
    client: StdMmsConnection,
) -> Pair {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "accept timeout");
        match listener
            .accept_with_admission(admission, RESERVED_OCTETS, |_| {
                Ok::<_, Infallible>(responder())
            })
            .unwrap()
        {
            MmsAcceptStatus::Accepted(server) => {
                return Pair {
                    client,
                    server: *server,
                    association: AssociationId(association),
                };
            }
            MmsAcceptStatus::WouldBlock => thread::yield_now(),
        }
    }
}

fn pump_server(pair: &mut Pair, model: &mut FixedMmsModel) -> MmsPumpStatus {
    let subject = AuthorizationSubject {
        association: pair.association,
        principal: None,
        evidence: AuthenticationEvidence {
            acse: false,
            tls: false,
        },
    };
    model
        .pump_connection_authorized(&mut pair.server, context(), 1, subject, &TestPolicy)
        .unwrap()
}

fn next_event(pair: &mut Pair, model: &mut FixedMmsModel) -> MmsEvent {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "MMS event timeout");
        match pair.client.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(event) => return event,
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            status @ MmsPumpStatus::EndOfStream => panic!("unexpected client status: {status:?}"),
        }
        match pump_server(pair, model) {
            MmsPumpStatus::Event(MmsEvent::AssociationRequested {
                application_context,
                authentication_present,
                ..
            }) => {
                assert!(!authentication_present);
                assert_eq!(
                    application_context,
                    ObjectIdentifier::new(vec![1, 0, 9506, 2, 3]).unwrap()
                );
                let results = [1, 3].map(|_| ContextResult {
                    result: ContextResultKind::Acceptance,
                    transfer_syntax: Some(ObjectIdentifier::new(vec![2, 1, 1]).unwrap()),
                    provider_reason: None,
                });
                pair.server
                    .respond_association(
                        None,
                        None,
                        &results,
                        AssociateResponse {
                            application_context: &application_context,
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
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            status => panic!("unexpected server status: {status:?}"),
        }
        thread::yield_now();
    }
}

fn queue_read(pair: &mut Pair) {
    pair.client
        .runner_mut()
        .queue_read::<TcpError>(
            7,
            90,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![VARIABLE]),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
}

fn assert_read(pair: &mut Pair, model: &mut FixedMmsModel, expected: bool) {
    let MmsEvent::Data(data) = next_event(pair, model) else {
        panic!("expected Read response")
    };
    assert_eq!(
        pair.client
            .runner_mut()
            .accept_read_response::<TcpError>(&data, 1, VariableAccessLimits::default())
            .unwrap(),
        [ReadResult::Success(OwnedData::Boolean(expected))]
    );
}

fn write(pair: &mut Pair, model: &mut FixedMmsModel, value: bool, expected: WriteResult) {
    pair.client
        .runner_mut()
        .queue_write::<TcpError>(
            7,
            90,
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![VARIABLE]),
                values: vec![Data::Boolean(value)],
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
    let MmsEvent::Data(data) = next_event(pair, model) else {
        panic!("expected Write response")
    };
    assert_eq!(
        pair.client
            .runner_mut()
            .accept_write_response::<TcpError>(&data, 1, VariableAccessLimits::default())
            .unwrap(),
        [expected]
    );
}

#[test]
fn negotiated_response_refusal_preserves_the_tcp_association() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};
    use openiec61850_mms::error_pdu::decode_confirmed_error;
    let listener = StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let admission = AdmissionController::new(AdmissionLimits {
        max_connections: 1,
        max_handshakes: 1,
        max_buffered_octets: RESERVED_OCTETS,
    })
    .unwrap();
    let mut runner = initiator_with_detail(Some(32));
    runner.begin::<TcpError>(None, None, Some(8)).unwrap();
    let client =
        StdMmsConnection::connect(listener.local_address().unwrap(), context(), runner).unwrap();
    let mut pair = accept_pair(&listener, &admission, 1, client);
    let mut model = model();
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    assert!(matches!(
        next_event(&mut pair, &mut model),
        MmsEvent::Associated(_)
    ));
    assert_eq!(pair.server.runner_mut().server_transmit_pdu_limit(), 32);
    pair.client
        .runner_mut()
        .queue_identify::<TcpError>(128, 90)
        .unwrap();
    for id in [128, 129] {
        if id == 129 {
            pair.client
                .runner_mut()
                .queue_write::<TcpError>(
                    id,
                    90,
                    &WriteRequest {
                        variables: VariableAccess::ListOfVariables(vec![VARIABLE; 12]),
                        values: vec![Data::Boolean(true); 12],
                    },
                    VariableAccessLimits::default(),
                )
                .unwrap();
        }
        let MmsEvent::Data(reply) = next_event(&mut pair, &mut model) else {
            panic!("resource refusal")
        };
        assert!(reply.len() <= 32);
        let error = decode_confirmed_error(&reply).unwrap();
        assert_eq!(error.invoke_id, id);
        assert_eq!(
            (
                error.service_error.error_class.class,
                error.service_error.error_class.value
            ),
            (3, 0)
        );
        pair.client
            .runner_mut()
            .accept_negative_response::<TcpError>(&reply, 1)
            .unwrap();
    }
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(pair.association), 32)
        .unwrap();
    assert_eq!(records.len(), 13);
    assert_eq!(records[0].object_reference, "$MMS/Identify");
    assert!(records.iter().all(|record| record.result
        == ServiceResult::Failure {
            error_class: 3,
            error_code: 0
        }));
    queue_read(&mut pair);
    assert_read(&mut pair, &mut model, false);
    write(&mut pair, &mut model, true, WriteResult::Success);
    queue_read(&mut pair);
    assert_read(&mut pair, &mut model, true);
}

#[test]
fn resource_refusal_drains_under_pressure_without_tracking_twice() {
    use super::AssociationFixedHandler;
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};
    use openiec61850_mms::{confirmed::encode_identify_request, error_pdu::decode_confirmed_error};
    let listener = StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let admission = AdmissionController::new(AdmissionLimits {
        max_connections: 1,
        max_handshakes: 1,
        max_buffered_octets: RESERVED_OCTETS,
    })
    .unwrap();
    let mut runner = initiator_with_detail(Some(32));
    runner.begin::<TcpError>(None, None, Some(8)).unwrap();
    let client =
        StdMmsConnection::connect(listener.local_address().unwrap(), context(), runner).unwrap();
    let mut pair = accept_pair(&listener, &admission, 1, client);
    let mut model = model();
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    assert!(matches!(
        next_event(&mut pair, &mut model),
        MmsEvent::Associated(_)
    ));
    let runner = pair.server.runner_mut();
    let filler = [0xa1, 0];
    let mut queued = 0;
    while runner.queue_data::<TcpError>(&filler).is_ok() {
        queued += 1;
        assert!(queued < 8192);
    }
    assert!(queued > 0);
    let mut request = Vec::new();
    encode_identify_request(128, &mut request);
    let mut handler = AssociationFixedHandler {
        model: &mut model,
        association: pair.association,
    };
    assert!(
        runner
            .dispatch_confirmed_pdu::<TcpError, _>(&request, &mut handler)
            .is_err()
    );
    let prepared = runner
        .prepared_server_output()
        .expect("retained resource refusal")
        .to_vec();
    let error = decode_confirmed_error(&prepared).unwrap();
    assert_eq!(error.invoke_id, 128);
    for _ in 0..queued {
        assert_eq!(
            next_event(&mut pair, &mut model),
            MmsEvent::Data(filler.to_vec())
        );
    }
    assert_eq!(next_event(&mut pair, &mut model), MmsEvent::Data(prepared));
    assert!(pair.server.runner_mut().prepared_server_output().is_none());
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(pair.association), 4)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 3,
            error_code: 0
        }
    );
    queue_read(&mut pair);
    assert_read(&mut pair, &mut model, false);
}

#[test]
fn two_clients_share_values_but_not_authorization_or_connection_lifetime() {
    let listener = StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let admission = AdmissionController::new(AdmissionLimits {
        max_connections: 2,
        max_handshakes: 2,
        max_buffered_octets: 2 * RESERVED_OCTETS,
    })
    .unwrap();
    let mut model = model();
    let mut writer = pair(&listener, &admission, 1);
    let mut reader = pair(&listener, &admission, 2);
    assert_eq!(admission.snapshot().handshakes, 2);
    assert!(matches!(
        next_event(&mut writer, &mut model),
        MmsEvent::Associated(_)
    ));
    assert!(matches!(
        next_event(&mut reader, &mut model),
        MmsEvent::Associated(_)
    ));
    assert_eq!(admission.snapshot().handshakes, 0);

    // A third socket is rejected before runner construction; existing peers survive.
    let excess = connect(&listener);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "quota rejection timeout");
        match listener.accept_with_admission(
            &admission,
            RESERVED_OCTETS,
            |_| -> Result<_, Infallible> { panic!("factory called past quota") },
        ) {
            Err(MmsAcceptError::Admission(AdmissionError::ConnectionLimit)) => break,
            Ok(MmsAcceptStatus::WouldBlock) => thread::yield_now(),
            _ => panic!("expected connection quota rejection"),
        }
    }
    drop(excess);
    assert_eq!(admission.snapshot().connections, 2);
    assert_eq!(admission.snapshot().buffered_octets, 2 * RESERVED_OCTETS);

    // Both associations concurrently register the same invoke ID.
    queue_read(&mut writer);
    queue_read(&mut reader);
    assert_read(&mut writer, &mut model, false);
    assert_read(&mut reader, &mut model, false);
    write(&mut writer, &mut model, true, WriteResult::Success);
    queue_read(&mut reader);
    assert_read(&mut reader, &mut model, true);
    write(&mut reader, &mut model, false, WriteResult::Failure(3));
    queue_read(&mut writer);
    assert_read(&mut writer, &mut model, true);

    // Abrupt loss of one client does not reset the common model or the other runner.
    drop(writer.client);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "disconnect timeout");
        match model
            .pump_connection(&mut writer.server, context(), 1)
            .unwrap()
        {
            MmsPumpStatus::EndOfStream => break,
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => thread::yield_now(),
            status @ MmsPumpStatus::Event(_) => panic!("unexpected disconnect status: {status:?}"),
        }
    }
    drop(writer.server);
    assert_eq!(admission.snapshot().connections, 1);
    assert_eq!(admission.snapshot().buffered_octets, RESERVED_OCTETS);
    queue_read(&mut reader);
    assert_read(&mut reader, &mut model, true);
    let mut replacement = pair(&listener, &admission, 3);
    assert!(matches!(
        next_event(&mut replacement, &mut model),
        MmsEvent::Associated(_)
    ));
    queue_read(&mut replacement);
    assert_read(&mut replacement, &mut model, true);
    drop((reader, replacement));
    assert_eq!(admission.snapshot().connections, 0);
    assert_eq!(admission.snapshot().handshakes, 0);
    assert_eq!(admission.snapshot().buffered_octets, 0);
}
