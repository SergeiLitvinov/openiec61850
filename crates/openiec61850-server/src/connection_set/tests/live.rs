//! Live local TCP evidence for scheduled association, Identify, release and quota cleanup.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
use super::*;
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::InitiateRequest;
use openiec61850_mms::connection::{StdMmsConnection, StdMmsListener};
use openiec61850_mms::runner::{MmsEvent, MmsRunner};
use openiec61850_mms::variable_access::{
    NamedVariableListWithAccess, ObjectName, VariableSpecification,
};
use openiec61850_platform::{AdmissionController, AdmissionLimits, TcpError};
use openiec61850_presentation::{ContextResult, ContextResultKind};
use std::time::{Duration, Instant};

fn initiator() -> MmsRunner {
    initiator_with_limit(None)
}

fn initiator_with_limit(local_detail_calling: Option<u32>) -> MmsRunner {
    let bits = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };
    MmsStackConfig::default()
        .unsecured_initiator::<TcpError>(
            2,
            InitiateRequest {
                local_detail_calling,
                proposed_max_outstanding_calling: 2,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            90,
        )
        .unwrap()
}

#[test]
fn idle_peer_does_not_block_live_association_services_and_release() {
    live_lifecycle(false);
}

#[test]
fn cooperative_shutdown_allows_release_and_expires_idle_peer() {
    live_lifecycle(true);
}

#[allow(
    clippy::too_many_lines,
    reason = "ordered two-peer TCP lifecycle proves scheduling and admission cleanup"
)]
fn live_lifecycle(shutdown: bool) {
    let listener = StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_address().unwrap();
    let admission = AdmissionController::new(AdmissionLimits {
        max_connections: 2,
        max_handshakes: 2,
        max_buffered_octets: 16 * 1024 * 1024,
    })
    .unwrap();
    let mut set = MmsServerConnections::new(NonZeroUsize::new(2).unwrap());
    let idle = StdMmsConnection::connect(address, context(), initiator()).unwrap();
    let mut runner = initiator();
    runner.begin::<TcpError>(None, None, Some(8)).unwrap();
    let mut client = StdMmsConnection::connect(address, context(), runner).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while set.len() < 2 {
        assert!(Instant::now() < deadline);
        match set
            .accept_with(&listener, &admission, 8 * 1024 * 1024, 90, |_| {
                Ok::<_, Infallible>(responder())
            })
            .unwrap()
        {
            ServerAccept::Accepted(_) | ServerAccept::WouldBlock => {}
            status @ ServerAccept::NotAccepting(_) => panic!("unexpected accept status {status:?}"),
        }
        std::thread::yield_now();
    }
    let mut array_value = Vec::new();
    openiec61850_mms::data::encode_data(
        &openiec61850_mms::data::Data::Array(vec![
            openiec61850_mms::data::Data::Boolean(false),
            openiec61850_mms::data::Data::Boolean(true),
        ]),
        &mut array_value,
    )
    .unwrap();
    let mut model = FixedMmsModel::new_variables(
        b"test",
        b"model",
        b"1",
        vec![crate::fixed_model::FixedVariable {
            domain: b"LD0".to_vec(),
            item: b"LLN0$ST$x".to_vec(),
            encoded_value: array_value,
        }],
        FixedModelLimits::default(),
    )
    .unwrap();
    if shutdown {
        set.begin_shutdown(50);
    }
    drop(listener); // OS listener/backlog ownership remains with the application.
    let mut identified = false;
    let mut released = false;
    let mut defined = false;
    let mut selected_read = false;
    let mut data_set_owner = None;
    let mut closed = false;
    let mut client_eof = false;
    while !(closed && client_eof) {
        assert!(
            Instant::now() < deadline,
            "live scheduled lifecycle timeout"
        );
        match client.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::Associated(_)) => client
                .runner_mut()
                .queue_identify::<TcpError>(1, 90)
                .unwrap(),
            MmsPumpStatus::Event(MmsEvent::Data(data)) if !identified => {
                let identity = client
                    .runner_mut()
                    .accept_identify_response::<TcpError>(&data, 1)
                    .unwrap();
                assert_eq!(identity.model_name, b"model");
                identified = true;
                client
                    .runner_mut()
                    .queue_define_data_set::<TcpError>(
                        2,
                        90,
                        &NamedVariableListWithAccess {
                            name: ObjectName::AssociationSpecific(b"live"),
                            variables: vec![VariableSpecification {
                                name: ObjectName::DomainSpecific {
                                    domain_id: b"LD0",
                                    item_id: b"LLN0$ST$x",
                                },
                                alternate_access: Some(
                                    openiec61850_mms::variable_access::AlternateAccess::Index(1),
                                ),
                            }],
                        },
                    )
                    .unwrap();
            }
            MmsPumpStatus::Event(MmsEvent::Data(data)) if !defined => {
                client
                    .runner_mut()
                    .accept_define_data_set::<TcpError>(&data, 1)
                    .unwrap();
                defined = true;
                let owner = data_set_owner.unwrap();
                assert_eq!(model.data_sets_mut().dynamic_references(owner).len(), 1);
                assert_eq!(
                    model.data_sets_mut().dynamic_references(AssociationId(0)),
                    [] as [std::string::String; 0]
                );
                client
                    .runner_mut()
                    .queue_read::<TcpError>(
                        3,
                        90,
                        &openiec61850_mms::variable_access::ReadRequest {
                            specification_with_result: false,
                            variables:
                                openiec61850_mms::variable_access::VariableAccess::VariableListName(
                                    ObjectName::AssociationSpecific(b"live"),
                                ),
                        },
                        openiec61850_mms::variable_access::VariableAccessLimits::default(),
                    )
                    .unwrap();
            }
            MmsPumpStatus::Event(MmsEvent::Data(data)) => {
                let results = client
                    .runner_mut()
                    .accept_read_response::<TcpError>(
                        &data,
                        1,
                        openiec61850_mms::variable_access::VariableAccessLimits::default(),
                    )
                    .unwrap();
                assert_eq!(
                    results,
                    [openiec61850_mms::runner::ReadResult::Success(
                        openiec61850_mms::runner::OwnedData::Boolean(true)
                    )]
                );
                selected_read = true;
                client.runner_mut().begin_release::<TcpError>(None).unwrap();
            }
            MmsPumpStatus::Event(MmsEvent::Released) => {
                released = true;
                assert_eq!(
                    client.shutdown_write().unwrap(),
                    MmsShutdownStatus::Shutdown
                );
            }
            MmsPumpStatus::EndOfStream => client_eof = true,
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            status @ MmsPumpStatus::Event(_) => panic!("unexpected client status {status:?}"),
        }
        match set.poll_unsecured(&mut model, context(), 1).unwrap() {
            ServerPoll::Active {
                id,
                status:
                    MmsPumpStatus::Event(MmsEvent::AssociationRequested {
                        application_context,
                        authentication_present,
                        ..
                    }),
            } => {
                data_set_owner = Some(id.association_id());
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
                set.connection_mut(id)
                    .unwrap()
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
                assert!(set.set_deadline(id, 95));
            }
            ServerPoll::Active {
                id,
                status: MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }),
            } => {
                set.connection_mut(id)
                    .unwrap()
                    .runner_mut()
                    .respond_release::<TcpError>(None)
                    .unwrap();
            }
            ServerPoll::Active {
                status: MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock,
                ..
            } => {}
            ServerPoll::Closed {
                reason: ConnectionClosed::EndOfStream,
                ..
            } => closed = true,
            status => panic!("unexpected scheduled status {status:?}"),
        }
        std::thread::yield_now();
    }
    assert!(identified && defined && selected_read && released);
    assert_eq!(
        model
            .data_sets_mut()
            .dynamic_references(data_set_owner.unwrap()),
        [] as [std::string::String; 0]
    );
    assert_eq!(set.len(), 1);
    assert_eq!(admission.snapshot().connections, 1);
    assert_eq!(admission.snapshot().handshakes, 1);
    if shutdown {
        assert_eq!(
            set.shutdown_state(),
            ServerShutdown::Draining { deadline_ms: 50 }
        );
        assert!(matches!(
            set.poll_unsecured(&mut model, context(), 50).unwrap(),
            ServerPoll::Closed {
                reason: ConnectionClosed::ShutdownDeadlineElapsed,
                ..
            }
        ));
        assert_eq!(set.shutdown_state(), ServerShutdown::Stopped);
        drop(idle);
    } else {
        drop(idle);
        while !set.is_empty() {
            assert!(Instant::now() < deadline);
            set.poll_unsecured(&mut model, context(), 1).unwrap();
            std::thread::yield_now();
        }
    }
    assert_eq!(admission.snapshot().connections, 0);
    assert_eq!(admission.snapshot().handshakes, 0);
    assert_eq!(admission.snapshot().buffered_octets, 0);
}

mod data_sets;
