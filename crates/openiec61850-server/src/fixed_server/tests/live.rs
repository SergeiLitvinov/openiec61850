//! Real TCP lifecycle: shared model, authorization, association ownership and drain.
mod scl_inputs;
use super::{Application, context, limits};
use crate::connection_set::{ConnectionClosed, ServerShutdown};
use crate::fixed_model::{FixedMmsModel, FixedModelLimits, FixedVariable};
use crate::fixed_server::{FixedMmsServer, FixedServerClose, FixedServerEvent, ServerConnectionId};
use openiec61850_mms::connection::{MmsPumpStatus, StdMmsConnection, StdMmsListener};
use openiec61850_mms::runner::{MmsEvent, OwnedData, ReadResult};
use openiec61850_mms::variable_access::{
    NamedVariableListWithAccess, ObjectName, ReadRequest, VariableAccess, VariableAccessLimits,
    VariableSpecification, WriteRequest, WriteResult,
};
use openiec61850_mms::{BitString, InitiateRequest, data::Data, stack::MmsStackConfig};
use openiec61850_platform::{StdTcpListener, TcpError};
use std::time::{Duration, Instant};

type Server = FixedMmsServer<StdTcpListener, Application>;

#[test]
#[ignore = "requires OPENIEC61850_CONTROL_PEER built from the pinned upstream source"]
fn pinned_upstream_fixed_control_diagnostics() {
    run_fixed_control_peer("fixed-diagnostics", false);
    let (direct, calls) =
        crate::fixed_model::control_peer_model(crate::control::ControlModel::Direct);
    run_fixed_peer("fixed-duplicate-number", direct, |_, _| {});
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    run_fixed_control_peer("fixed-scheduled-termination", true);
    let (model, calls) =
        crate::fixed_model::control_peer_model(crate::control::ControlModel::SelectBeforeOperate);
    run_fixed_peer("fixed-sbo-isolation", model, |_, _| {});
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    run_fixed_peer(
        "fixed-selected-setting",
        crate::fixed_model::setting_peer_model(),
        |_, _| {},
    );
    for (limit, profile) in [(1, "fixed-discovery-refusal"), (2, "fixed-discovery-exact")] {
        let mut model = FixedMmsModel::new_variables(
            b"test",
            b"model",
            b"1",
            [b"LLN0$ST$b", b"LLN0$ST$a"]
                .into_iter()
                .map(|item| FixedVariable {
                    domain: b"LD0".to_vec(),
                    item: item.to_vec(),
                    encoded_value: vec![0x83, 1, 0],
                })
                .collect(),
            FixedModelLimits::default(),
        )
        .unwrap();
        model.set_name_list_page_size(1).unwrap();
        model.set_name_list_scan_entries(limit).unwrap();
        run_fixed_peer(profile, model, |_, _| {});
    }
}

fn run_fixed_control_peer(profile: &str, scheduled: bool) {
    use std::sync::atomic::Ordering;
    let (model, calls) = if scheduled {
        crate::fixed_model::reattached_control_model()
    } else {
        crate::fixed_model::control_peer_model(
            crate::control::ControlModel::SelectBeforeOperateEnhanced,
        )
    };
    let mut completed = false;
    run_fixed_peer(profile, model, |server, owner| {
        if scheduled && !completed && calls.load(Ordering::SeqCst) == 1 {
            server
                .model_mut()
                .complete_control(
                    "LD/LLN0$CO$Pos",
                    owner.expect("associated command owner"),
                    1,
                    crate::control::CommandTermination::Success,
                )
                .unwrap();
            completed = true;
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

fn run_fixed_peer(
    profile: &str,
    model: FixedMmsModel,
    mut after_poll: impl FnMut(&mut Server, Option<crate::report_control::AssociationId>),
) {
    let mut server = FixedMmsServer::new(
        StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
        model,
        Application::default(),
        crate::fixed_server::FixedServerLimits {
            association_timeout_ms: 8_000,
            ..limits()
        },
    )
    .unwrap();
    let port = server.local_address().unwrap().port().to_string();
    let peer = std::env::var_os("OPENIEC61850_CONTROL_PEER").expect("set upstream peer path");
    let mut child = std::process::Command::new(peer)
        .args([port.as_str(), profile, "4"])
        .spawn()
        .unwrap();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(10);
    let mut owner = None;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "upstream client exited with {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("upstream fixed control test timed out");
        }
        let now = u64::try_from(start.elapsed().as_millis()).unwrap();
        if let FixedServerEvent::Associated(id) = server.poll(context(), now).unwrap() {
            owner.get_or_insert(id.association_id());
        }
        after_poll(&mut server, owner);
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn start() -> Server {
    let model = FixedMmsModel::new_variables(
        b"test",
        b"model",
        b"1",
        vec![FixedVariable {
            domain: b"LD0".to_vec(),
            item: b"LLN0$CF$x".to_vec(),
            encoded_value: vec![0x83, 1, 0],
        }],
        FixedModelLimits::default(),
    )
    .unwrap();
    start_with_model(model)
}

fn start_with_model(model: FixedMmsModel) -> Server {
    FixedMmsServer::new(
        StdMmsListener::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
        model,
        Application::default(),
        limits(),
    )
    .unwrap()
}

#[test]
fn named_branch_log_control_writes_follow_live_service_state() {
    use crate::fixed_model::BranchAccessPolicy;
    use openiec61850_mms::variable_access::{
        AlternateAccess, AlternateAccessBranch, AlternateAccessStep,
    };

    let mut model = crate::fixed_model::setting_peer_model();
    model.set_branch_access_policy(BranchAccessPolicy::OrderedStructure);
    let mut server = start_with_model(model);
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    for (component, value, expected) in [
        (&b"IntgPd"[..], Data::Unsigned(500), WriteResult::Failure(3)),
        (b"LogEna", Data::Boolean(false), WriteResult::Success),
        (b"IntgPd", Data::Unsigned(500), WriteResult::Success),
    ] {
        client
            .runner_mut()
            .queue_write::<TcpError>(
                4,
                900,
                &WriteRequest {
                    variables: VariableAccess::ListOfVariableSpecifications(vec![
                        VariableSpecification {
                            name: ObjectName::DomainSpecific {
                                domain_id: b"TestIEDLD0",
                                item_id: b"LLN0$LG$log",
                            },
                            alternate_access: Some(AlternateAccess::Branches(vec![
                                AlternateAccessBranch::Named {
                                    component_name: b"field",
                                    path: vec![AlternateAccessStep::Component(component)],
                                },
                            ])),
                        },
                    ]),
                    values: vec![Data::Structure(vec![value])],
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
        let bytes = data(&mut server, &mut client);
        let results = client
            .runner_mut()
            .accept_write_response::<TcpError>(&bytes, 1, VariableAccessLimits::default())
            .unwrap();
        assert_eq!(results, [expected]);
    }
    for (item, expected) in [
        (&b"LLN0$LG$log$LogEna"[..], Data::Boolean(false)),
        (b"LLN0$LG$log$IntgPd", Data::Unsigned(500)),
    ] {
        assert_eq!(
            server.model().read_local(&VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"TestIEDLD0",
                    item_id: item,
                },
                alternate_access: None,
            }),
            openiec61850_mms::variable_access::AccessResult::Success(expected)
        );
    }
}

fn connect(server: &Server) -> StdMmsConnection {
    let bits = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };
    let mut runner = MmsStackConfig::default()
        .unsecured_initiator::<TcpError>(
            2,
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 2,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            900,
        )
        .unwrap();
    runner.begin::<TcpError>(None, None, Some(8)).unwrap();
    StdMmsConnection::connect(server.local_address().unwrap(), context(), runner).unwrap()
}
fn event(server: &mut Server, client: &mut StdMmsConnection) -> MmsEvent {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "owned lifecycle stalled");
        match server.poll(context(), 1).unwrap() {
            FixedServerEvent::Idle
            | FixedServerEvent::Accepted(_)
            | FixedServerEvent::Associated(_)
            | FixedServerEvent::ConcludeRefused(_) => {}
            other => panic!("unexpected server event: {other:?}"),
        }
        match client.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(event) => return event,
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            other @ MmsPumpStatus::EndOfStream => panic!("unexpected client status: {other:?}"),
        }
        std::thread::yield_now();
    }
}
fn data(server: &mut Server, client: &mut StdMmsConnection) -> Vec<u8> {
    let MmsEvent::Data(data) = event(server, client) else {
        panic!("expected data");
    };
    data
}

#[test]
fn initiate_response_advertises_status_journal_and_reports_without_files() {
    let mut server = start();
    let mut client = connect(&server);
    let MmsEvent::Associated(parameters) = event(&mut server, &mut client) else {
        panic!("expected association");
    };
    let expected = server.model().supported_services();
    assert_eq!(parameters.services_supported, expected.bit_string().bytes);
    assert_eq!(parameters.services_supported_unused_bits, 3);
    assert_ne!(parameters.services_supported[8] & 0x40, 0, "ReadJournal");
    assert_ne!(parameters.services_supported[9] & 1, 0, "InformationReport");
    assert_ne!(parameters.services_supported[0] & 0x80, 0, "Status");
    assert_eq!(
        parameters.services_supported[9] & 0xfc,
        0,
        "file operations"
    );
}

#[test]
fn status_snapshot_changes_on_an_existing_tcp_association_without_changing_authorization() {
    use openiec61850_mms::services::{
        LogicalStatus, PhysicalStatus, StatusResponse, decode_status_response,
        encode_status_request,
    };
    let mut server = start();
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    for (id, extended) in [(20, false), (21, true)] {
        if extended {
            server
                .model_mut()
                .set_status(StatusResponse {
                    logical: LogicalStatus::LimitedServicesPermitted,
                    physical: PhysicalStatus::NeedsCommissioning,
                    local_detail: Some(BitString {
                        unused_bits: 4,
                        bytes: &[0xa0],
                    }),
                })
                .unwrap();
        }
        let mut request = Vec::new();
        encode_status_request(id, extended, &mut request);
        client
            .runner_mut()
            .queue_confirmed_request::<TcpError>(
                id,
                900,
                openiec61850_mms::confirmed::decode_confirmed_request(&request)
                    .unwrap()
                    .service,
            )
            .unwrap();
        let response = data(&mut server, &mut client);
        client
            .runner_mut()
            .accept_confirmed_response::<TcpError>(&response, 1)
            .unwrap();
        let (returned, status) = decode_status_response(&response).unwrap();
        assert_eq!(returned, id);
        assert_eq!(status, server.model().status());
    }
    // Descriptive status never silently changes model write authorization.
    assert_eq!(write(&mut server, &mut client), WriteResult::Success);
}
fn associate(server: &mut Server, client: &mut StdMmsConnection) -> ServerConnectionId {
    assert!(matches!(event(server, client), MmsEvent::Associated(_)));
    *server
        .peers
        .iter()
        .find(|(_, peer)| peer.identity.is_some())
        .unwrap()
        .0
}
fn access() -> VariableAccess<'static> {
    VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$CF$x",
        },
        alternate_access: None,
    }])
}
fn write(server: &mut Server, client: &mut StdMmsConnection) -> WriteResult {
    client
        .runner_mut()
        .queue_write::<TcpError>(
            4,
            900,
            &WriteRequest {
                variables: access(),
                values: vec![Data::Boolean(true)],
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
    let bytes = data(server, client);
    client
        .runner_mut()
        .accept_write_response::<TcpError>(&bytes, 1, VariableAccessLimits::default())
        .unwrap()[0]
}
fn read(server: &mut Server, client: &mut StdMmsConnection, expected: bool) {
    client
        .runner_mut()
        .queue_read::<TcpError>(
            5,
            900,
            &ReadRequest {
                specification_with_result: false,
                variables: access(),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
    let bytes = data(server, client);
    assert_eq!(
        client
            .runner_mut()
            .accept_read_response::<TcpError>(&bytes, 1, VariableAccessLimits::default())
            .unwrap(),
        [ReadResult::Success(OwnedData::Boolean(expected))]
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one complete TCP lifecycle verifies ownership through final cleanup"
)]
fn owned_server_serves_and_authorizes_while_idle_peer_waits_then_cleans_every_owner() {
    let mut server = start();
    // A connected TCP peer that never sends COTP cannot monopolize the scheduler.
    let idle = std::net::TcpStream::connect(server.local_address().unwrap()).unwrap();
    let mut client = connect(&server);
    let owner = associate(&mut server, &mut client);
    assert_eq!(server.usage().connections, 2);
    assert_eq!(server.usage().handshakes, 1);
    client
        .runner_mut()
        .queue_identify::<TcpError>(1, 900)
        .unwrap();
    let bytes = data(&mut server, &mut client);
    assert_eq!(
        client
            .runner_mut()
            .accept_identify_response::<TcpError>(&bytes, 1)
            .unwrap()
            .model_name,
        b"model"
    );

    client
        .runner_mut()
        .queue_define_data_set::<TcpError>(
            2,
            900,
            &NamedVariableListWithAccess {
                name: ObjectName::AssociationSpecific(b"owned"),
                variables: vec![VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: b"LD0",
                        item_id: b"LLN0$CF$x",
                    },
                    alternate_access: None,
                }],
            },
        )
        .unwrap();
    let bytes = data(&mut server, &mut client);
    client
        .runner_mut()
        .accept_define_data_set::<TcpError>(&bytes, 1)
        .unwrap();
    assert_eq!(
        server
            .model
            .data_sets_mut()
            .dynamic_references(owner.association_id())
            .len(),
        1
    );
    server.application_mut().deny_write = true;
    assert!(matches!(
        write(&mut server, &mut client),
        WriteResult::Failure(_)
    ));
    read(&mut server, &mut client, false);
    server.application_mut().deny_write = false;
    assert_eq!(write(&mut server, &mut client), WriteResult::Success);
    read(&mut server, &mut client, true);
    assert_eq!(server.application.authentications, 1);
    let events = server.application.events.borrow();
    assert!(events.iter().any(|e| matches!(
        e.kind,
        super::super::ServerAuditKind::Authenticated { tls: false }
    )));
    assert!(events.iter().any(|e| matches!(
        e.kind,
        super::super::ServerAuditKind::Authorization {
            decision: crate::authorization::AuthorizationDecision::Deny(_),
            ..
        }
    )));
    drop(events);

    server.begin_shutdown(80);
    assert!(server.local_address().is_none());
    client.runner_mut().begin_release::<TcpError>(None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut closed = false;
    let mut eof = false;
    while !(closed && eof) {
        assert!(Instant::now() < deadline);
        match server.poll(context(), 1).unwrap() {
            FixedServerEvent::Closed {
                id,
                release_requested: true,
                reason: FixedServerClose::Connection(ConnectionClosed::EndOfStream),
            } => {
                assert_eq!(id, owner);
                closed = true;
            }
            FixedServerEvent::Idle | FixedServerEvent::Releasing(_) => {}
            other => panic!("unexpected closing event: {other:?}"),
        }
        match client.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::Released) => {
                client.shutdown_write().unwrap();
            }
            MmsPumpStatus::EndOfStream => eof = true,
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            other @ MmsPumpStatus::Event(_) => panic!("unexpected client close: {other:?}"),
        }
        std::thread::yield_now();
    }
    assert_eq!(
        server
            .model
            .data_sets_mut()
            .dynamic_references(owner.association_id()),
        [] as [std::string::String; 0]
    );
    assert_eq!(server.usage().connections, 1);
    assert!(matches!(
        server.poll(context(), 80).unwrap(),
        FixedServerEvent::Closed {
            reason: FixedServerClose::Connection(ConnectionClosed::ShutdownDeadlineElapsed),
            ..
        }
    ));
    assert_eq!(server.usage().connections, 0);
    assert_eq!(server.usage().handshakes, 0);
    assert_eq!(server.usage().buffered_octets, 0);
    assert_eq!(server.shutdown_state(), ServerShutdown::Stopped);
    drop(idle);
}

#[test]
fn authentication_rejection_releases_quota_and_next_peer_can_associate() {
    let mut server = start();
    server.application_mut().reject = true;
    let mut rejected = connect(&server);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        if matches!(
            server.poll(context(), 1).unwrap(),
            FixedServerEvent::Closed {
                reason: FixedServerClose::AssociationDenied,
                ..
            }
        ) {
            break;
        }
        rejected.pump(context(), 1).unwrap();
        std::thread::yield_now();
    }
    assert_eq!(server.usage().connections, 0);
    assert_eq!(server.usage().handshakes, 0);
    server.application_mut().reject = false;
    let mut replacement = connect(&server);
    associate(&mut server, &mut replacement);
    assert_eq!(server.usage().connections, 1);
    assert_eq!(server.usage().handshakes, 0);
    server.begin_shutdown(2);
    assert!(matches!(
        server.poll(context(), 2).unwrap(),
        FixedServerEvent::Closed { .. }
    ));
    assert_eq!(server.shutdown_state(), ServerShutdown::Stopped);
}

#[test]
fn release_without_peer_eof_has_a_fixed_deadline() {
    let mut server = start();
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    client.runner_mut().begin_release::<TcpError>(None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        if matches!(
            server.poll(context(), 10).unwrap(),
            FixedServerEvent::Releasing(_)
        ) {
            break;
        }
        client.pump(context(), 10).unwrap();
        std::thread::yield_now();
    }
    // Do not acknowledge the response or half-close; traffic cannot renew the deadline.
    server.begin_shutdown(500);
    assert!(matches!(
        server.poll(context(), 60).unwrap(),
        FixedServerEvent::Closed {
            release_requested: true,
            reason: FixedServerClose::Connection(ConnectionClosed::DeadlineElapsed),
            ..
        }
    ));
    assert_eq!(server.usage().buffered_octets, 0);
}

#[test]
fn conclude_without_acse_release_expires_without_renewing_deadline() {
    let mut server = start();
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    client
        .runner_mut()
        .acse_mut()
        .queue_data::<TcpError>(&[0x8b, 0])
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        if matches!(
            server.poll(context(), 10).unwrap(),
            FixedServerEvent::Concluding(_)
        ) {
            break;
        }
        client.pump(context(), 10).unwrap();
        std::thread::yield_now();
    }
    server.begin_shutdown(500);
    assert!(matches!(
        server.poll(context(), 60).unwrap(),
        FixedServerEvent::Closed {
            release_requested: false,
            reason: FixedServerClose::Connection(ConnectionClosed::DeadlineElapsed),
            ..
        }
    ));
    assert_eq!(server.usage().buffered_octets, 0);
}

#[test]
fn std_bootstrap_validates_limits_before_binding_and_drop_releases_listener() {
    use crate::fixed_server::{FixedServerBindError, StdFixedMmsServer};
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut bounds = limits();
    bounds.handshake_timeout_ms = 0;
    assert!(matches!(
        StdFixedMmsServer::bind(
            occupied.local_addr().unwrap(),
            super::model(),
            Application::default(),
            bounds
        ),
        Err(FixedServerBindError::Limits(_))
    ));
    let server = StdFixedMmsServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        super::model(),
        Application::default(),
        limits(),
    )
    .unwrap();
    let address = server.local_address().unwrap();
    drop(server);
    let rebound = std::net::TcpListener::bind(address).unwrap();
    assert_eq!(rebound.local_addr().unwrap(), address);
}

#[test]
fn peer_abort_cleans_dynamic_sets_and_quota_before_replacement_association() {
    let mut server = start();
    let mut client = connect(&server);
    let owner = associate(&mut server, &mut client);
    client
        .runner_mut()
        .queue_define_data_set::<TcpError>(
            2,
            900,
            &NamedVariableListWithAccess {
                name: ObjectName::AssociationSpecific(b"aborted"),
                variables: vec![VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: b"LD0",
                        item_id: b"LLN0$CF$x",
                    },
                    alternate_access: None,
                }],
            },
        )
        .unwrap();
    let bytes = data(&mut server, &mut client);
    client
        .runner_mut()
        .accept_define_data_set::<TcpError>(&bytes, 1)
        .unwrap();
    assert_eq!(
        server
            .model
            .data_sets_mut()
            .dynamic_references(owner.association_id())
            .len(),
        1
    );
    client
        .runner_mut()
        .abort::<TcpError>(openiec61850_acse::AbortSource::User, None)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        match server.poll(context(), 1).unwrap() {
            FixedServerEvent::Closed {
                id,
                release_requested: false,
                reason:
                    FixedServerClose::PeerAbort {
                        source: openiec61850_acse::AbortSource::User,
                        diagnostic: None,
                    },
            } => {
                assert_eq!(id, owner);
                break;
            }
            FixedServerEvent::Idle => {}
            other => panic!("unexpected abort: {other:?}"),
        }
        client.pump(context(), 1).unwrap();
        std::thread::yield_now();
    }
    assert_eq!(server.usage().connections, 0);
    assert_eq!(server.usage().buffered_octets, 0);
    assert_eq!(
        server
            .model
            .data_sets_mut()
            .dynamic_references(owner.association_id()),
        [] as [std::string::String; 0]
    );
    let mut replacement = connect(&server);
    let new_owner = associate(&mut server, &mut replacement);
    assert_ne!(new_owner, owner);
    assert_eq!(server.usage().handshakes, 0);
}

#[test]
fn online_type_metadata_is_served_over_owned_tcp_connection() {
    use openiec61850_mms::variable_access::type_description::{TypeDescription, TypeLimits};
    let mut server = start();
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$CF$x",
    };
    server
        .model
        .set_variable_type(name, TypeDescription::Boolean)
        .unwrap();
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    let limits = TypeLimits::default();
    client
        .runner_mut()
        .queue_variable_attributes::<TcpError>(6, 900, name, limits)
        .unwrap();
    let bytes = data(&mut server, &mut client);
    // Wrong typed acceptor must not consume the pending type query.
    assert!(
        client
            .runner_mut()
            .accept_identify_response::<TcpError>(&bytes, 1)
            .is_err()
    );
    let attributes = client
        .runner_mut()
        .accept_variable_attributes::<TcpError>(&bytes, 1, limits)
        .unwrap();
    assert_eq!(attributes.description, TypeDescription::Boolean);
    assert!(!attributes.deletable);
    assert_eq!(write(&mut server, &mut client), WriteResult::Success);
    read(&mut server, &mut client, true);
    client
        .runner_mut()
        .queue_variable_attributes::<TcpError>(7, 900, name, limits)
        .unwrap();
    let bytes = data(&mut server, &mut client);
    assert_eq!(
        client
            .runner_mut()
            .accept_variable_attributes::<TcpError>(&bytes, 1, limits)
            .unwrap(),
        attributes
    );
    server.begin_shutdown(2);
    assert!(matches!(
        server.poll(context(), 2).unwrap(),
        FixedServerEvent::Closed { .. }
    ));
    assert_eq!(server.usage().connections, 0);
}

#[test]
fn conclude_refusal_preserves_identity_model_quota_and_original_deadline() {
    let mut server = start();
    server
        .model_mut()
        .enable_service_tracking(Default::default())
        .unwrap();
    server.application.reject_conclude = true;
    let mut client = connect(&server);
    let owner = associate(&mut server, &mut client);
    assert_eq!(write(&mut server, &mut client), WriteResult::Success);
    let original_deadline = server.peers[&owner].deadline_ms;
    let original_usage = server.usage();
    client.runner_mut().queue_conclude::<TcpError>().unwrap();
    let mut refused = false;
    let mut notified = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !refused || !notified {
        assert!(Instant::now() < deadline);
        match server.poll(context(), 1).unwrap() {
            FixedServerEvent::ConcludeRefused(id) => {
                assert_eq!(id, owner);
                notified = true;
            }
            FixedServerEvent::Idle => {}
            other => panic!("unexpected refusal: {other:?}"),
        }
        match client.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::ConcludeRefused(error)) => {
                assert_eq!(error.error_class.class, 9);
                refused = true;
            }
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            other => panic!("unexpected client: {other:?}"),
        }
    }
    let lifecycle: Vec<_> = server
        .model()
        .service_tracking()
        .unwrap()
        .query(0, Some(owner.association_id()), 16)
        .unwrap()
        .into_iter()
        .filter(|r| r.service == crate::service_tracking::TrackedService::Association)
        .map(|r| (r.object_reference.as_str(), r.result))
        .collect();
    use crate::service_tracking::ServiceResult;
    assert_eq!(
        lifecycle,
        [
            ("$association/associate", ServiceResult::Success),
            (
                "$association/conclude",
                ServiceResult::Failure {
                    error_class: 9,
                    error_code: 1
                }
            )
        ]
    );
    assert_eq!(server.peers[&owner].deadline_ms, original_deadline);
    assert_eq!(server.usage(), original_usage);
    assert_eq!(server.application.conclude_requests, 1);
    read(&mut server, &mut client, true);
    // Refusal must neither shorten to the close budget nor extend the lifetime.
    assert!(matches!(
        server.poll(context(), 151).unwrap(),
        FixedServerEvent::Idle
    ));
    for _ in 0..4 {
        if let FixedServerEvent::Closed { id, .. } =
            server.poll(context(), original_deadline).unwrap()
        {
            assert_eq!(id, owner);
            assert_eq!(server.usage().connections, 0);
            return;
        }
    }
    panic!("original lifetime was extended");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one two-generation lifecycle proves non-replay after a queued mutation"
)]
fn p0_ied_reconnect_restores_association_but_never_replays_write() {
    use openiec61850_mms::client::{
        MmsClientEvent,
        tcp::{IedClient, IedClientEvent, IedClientState},
    };
    use openiec61850_mms::runner::ReconnectPolicy;
    let mut server = start();
    let factory = |deadline| {
        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        };
        MmsStackConfig::default().unsecured_initiator::<TcpError>(
            2,
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 2,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            deadline,
        )
    };
    let mut client = IedClient::unsecured(
        server.local_address().unwrap(),
        ReconnectPolicy {
            maximum_attempts: 2,
            initial_delay: 2,
            maximum_delay: 8,
        },
        100,
        factory,
    )
    .unwrap();
    let mut now = 1;
    let mut peer = None;
    let mut generations = Vec::new();
    let mut scheduled = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        if let FixedServerEvent::Associated(id) = server.poll(context(), now).unwrap() {
            peer = Some(id);
        }
        match client.poll(context(), now) {
            Ok(IedClientEvent::Mms {
                generation,
                event: MmsClientEvent::Associated,
            }) => {
                generations.push(generation);
                if generation == 0 {
                    client.client_mut().unwrap().identify(80).unwrap();
                } else {
                    // Drop the peer while a mutation is queued, before it can acknowledge it.
                    client
                        .client_mut()
                        .unwrap()
                        .write(
                            &WriteRequest {
                                variables: VariableAccess::ListOfVariables(vec![
                                    ObjectName::DomainSpecific {
                                        domain_id: b"LD0",
                                        item_id: b"LLN0$CF$x",
                                    },
                                ]),
                                values: vec![Data::Boolean(true)],
                            },
                            VariableAccessLimits::default(),
                            80,
                        )
                        .unwrap();
                    server.closed(peer.take().unwrap(), FixedServerClose::UnexpectedEvent);
                }
            }
            Ok(IedClientEvent::Mms {
                event: MmsClientEvent::Identified { .. },
                ..
            }) => {
                server.closed(peer.take().unwrap(), FixedServerClose::UnexpectedEvent);
            }
            Ok(IedClientEvent::ReconnectScheduled { until_ms, .. }) => {
                scheduled += 1;
                assert_eq!(scheduled, 1);
                assert!(matches!(
                    client.poll(context(), now).unwrap(),
                    IedClientEvent::Waiting { .. }
                ));
                now = until_ms;
            }
            Err(_) => {
                assert_eq!(client.state(), IedClientState::Stopped);
                break;
            }
            Ok(_) => {}
        }
        std::thread::yield_now();
    }
    assert_eq!(generations, [0, 1]);
    assert_eq!(scheduled, 1);
    assert!(matches!(
        client.poll(context(), now).unwrap(),
        IedClientEvent::Stopped
    ));
    assert_eq!(server.usage().connections, 0);
}

#[test]
fn p0_conclude_callback_requires_authorization() {
    let mut server = start();
    server.application.deny_conclude = true;
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    client.runner_mut().queue_conclude::<TcpError>().unwrap();
    assert!(matches!(
        event(&mut server, &mut client),
        MmsEvent::ConcludeRefused(_)
    ));
    assert_eq!(server.application.conclude_requests, 0);
    assert!(
        server
            .application
            .events
            .borrow()
            .iter()
            .any(|event| { event.kind == super::super::ServerAuditKind::ConcludeRefused })
    );
    assert!(
        !server
            .application
            .events
            .borrow()
            .iter()
            .any(|event| { event.kind == super::super::ServerAuditKind::Closing })
    );
    read(&mut server, &mut client, false);
    assert!(server.application.events.borrow().iter().any(|e| matches!(
        e.kind,
        super::super::ServerAuditKind::Authorization {
            service: crate::authorization::AuthorizedService::AssociationClose,
            decision: crate::authorization::AuthorizationDecision::Deny(_)
        }
    )));
}

#[test]
fn ied_application_update_is_visible_on_existing_association_and_failed_update_is_atomic() {
    let mut server = start();
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    let mut server = crate::IedServer::from_fixed(server);
    let reference = openiec61850_mms::data_reference::DataReference::parse(
        "LD0/LLN0.x",
        "CF".parse().unwrap(),
        256,
    )
    .unwrap();
    assert_eq!(
        server
            .update_value(&reference, &Data::Boolean(true))
            .unwrap(),
        WriteResult::Success
    );
    assert!(matches!(
        server.update_value(&reference, &Data::Integer(7)).unwrap(),
        WriteResult::Failure(_)
    ));
    assert_eq!(
        server.read_value(&reference),
        openiec61850_mms::variable_access::AccessResult::Success(Data::Boolean(true))
    );
    // Ownership transfer preserves the same listener, model and already established association.
    let mut server = server.into_fixed();
    read(&mut server, &mut client, true);
}

#[test]
fn discovery_filters_names_over_tcp_and_rechecks_policy_on_existing_association() {
    use openiec61850_mms::services::NameListLimits;
    use openiec61850_mms::variable_access::type_description::TypeDescription;
    let mut server = start();
    server
        .model_mut()
        .add_variable(
            FixedVariable {
                domain: b"LD0".to_vec(),
                item: b"LLN0$CF$y".to_vec(),
                encoded_value: vec![0x83, 1, 0],
            },
            TypeDescription::Boolean,
        )
        .unwrap();
    server.model_mut().set_name_list_page_size(1).unwrap();
    server.application_mut().deny_object = Some("LD0/LLN0$CF$x");
    let mut client = connect(&server);
    associate(&mut server, &mut client);
    client
        .runner_mut()
        .queue_variable_names::<TcpError>(201, 900, b"LD0", None)
        .unwrap();
    let bytes = data(&mut server, &mut client);
    let page = client
        .runner_mut()
        .accept_variable_names::<TcpError>(&bytes, 1, NameListLimits::default())
        .unwrap();
    assert_eq!(page.identifiers, vec![b"LLN0$CF$y".to_vec()]);
    assert!(page.continue_after.is_none());
    // The same established association observes the current application policy.
    server.application_mut().deny_object = None;
    client
        .runner_mut()
        .queue_variable_names::<TcpError>(202, 900, b"LD0", None)
        .unwrap();
    let bytes = data(&mut server, &mut client);
    let page = client
        .runner_mut()
        .accept_variable_names::<TcpError>(&bytes, 1, NameListLimits::default())
        .unwrap();
    assert_eq!(page.identifiers, vec![b"LLN0$CF$x".to_vec()]);
    assert_eq!(page.continue_after.as_deref(), Some(&b"LLN0$CF$x"[..]));
    client
        .runner_mut()
        .queue_variable_names::<TcpError>(203, 900, b"LD0", page.continue_after.as_deref())
        .unwrap();
    let bytes = data(&mut server, &mut client);
    let page = client
        .runner_mut()
        .accept_variable_names::<TcpError>(&bytes, 1, NameListLimits::default())
        .unwrap();
    assert_eq!(page.identifiers, vec![b"LLN0$CF$y".to_vec()]);
    assert!(page.continue_after.is_none());
}

#[test]
fn concrete_data_set_management_denial_preserves_tcp_association_and_registry() {
    use openiec61850_mms::runner::NegativeResponse;
    use openiec61850_mms::variable_access::{DeleteNamedVariableListRequest, DeleteScope};
    let mut server = start();
    let mut client = connect(&server);
    let owner = associate(&mut server, &mut client);
    let definition = NamedVariableListWithAccess {
        name: ObjectName::AssociationSpecific(b"owned"),
        variables: vec![VariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"LLN0$CF$x",
            },
            alternate_access: None,
        }],
    };
    for (id, denied) in [(211, true), (212, false)] {
        server.application_mut().deny_object = denied.then_some("$AA/owned");
        client
            .runner_mut()
            .queue_define_data_set::<TcpError>(id, 900, &definition)
            .unwrap();
        let bytes = data(&mut server, &mut client);
        if denied {
            let (actual_id, response) = client
                .runner_mut()
                .accept_negative_response::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(actual_id, id);
            assert!(
                matches!(response, NegativeResponse::Service { error_class, .. } if error_class.class == 7 && error_class.value == 3)
            );
            assert_eq!(
                server
                    .model
                    .data_sets_mut()
                    .dynamic_references(owner.association_id()),
                [] as [std::string::String; 0]
            );
        } else {
            client
                .runner_mut()
                .accept_define_data_set::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(
                server
                    .model
                    .data_sets_mut()
                    .dynamic_references(owner.association_id())
                    .len(),
                1
            );
        }
    }
    let deletion = DeleteNamedVariableListRequest {
        scope: DeleteScope::Specific,
        names: vec![definition.name],
        domain: None,
    };
    for (id, denied) in [(213, true), (214, false)] {
        server.application_mut().deny_object = denied.then_some("$AA/owned");
        client
            .runner_mut()
            .queue_delete_data_sets::<TcpError>(id, 900, &deletion)
            .unwrap();
        let bytes = data(&mut server, &mut client);
        if denied {
            let (actual_id, response) = client
                .runner_mut()
                .accept_negative_response::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(actual_id, id);
            assert!(
                matches!(response, NegativeResponse::Service { error_class, .. } if error_class.class == 7 && error_class.value == 3)
            );
            assert_eq!(
                server
                    .model
                    .data_sets_mut()
                    .dynamic_references(owner.association_id())
                    .len(),
                1
            );
        } else {
            let counts = client
                .runner_mut()
                .accept_delete_data_sets::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(counts.number_matched, 1);
            assert_eq!(counts.number_deleted, 1);
            assert_eq!(
                server
                    .model
                    .data_sets_mut()
                    .dynamic_references(owner.association_id()),
                [] as [std::string::String; 0]
            );
        }
    }
    read(&mut server, &mut client, false);
}

#[cfg(feature = "sqlite-files")]
#[test]
#[ignore = "requires the separately linked upstream ObtainFile client and temporary source directory"]
fn pinned_host_store_upload() {
    use crate::{
        files::{FilePath, FileService, FileStore, SqliteFileStore},
        service_tracking::{ServiceResult, TrackedService},
    };
    let source = std::env::var("OPENIEC61850_OBTAIN_SOURCE").unwrap();
    let database = std::path::Path::new(&source).join("server.db");
    let open_store = || SqliteFileStore::open(&database, 4, 8192).unwrap();
    let mut model = FixedMmsModel::new_variables(
        b"open-libiec61850",
        b"file",
        b"1",
        vec![],
        FixedModelLimits::default(),
    )
    .unwrap();
    model.enable_service_tracking(Default::default()).unwrap();
    model.set_file_service(FileService::new(Box::new(open_store()), Default::default()).unwrap());
    let mut server = start_with_model(model);
    server.application_mut().files = true;
    let peer = std::env::var_os("OPENIEC61850_OBTAIN_PEER").unwrap();
    let port = server.local_address().unwrap().port().to_string();
    for (file, mode) in [
        (
            "source-name-that-exceeds-a-sixty-four-byte-reverse-open-pdu-budget.bin",
            "budget-recovery",
        ),
        ("other.bin", "exists"),
    ] {
        let mut child = std::process::Command::new(&peer)
            .args([&port, &source, file, mode])
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "upstream ObtainFile {mode}");
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("upstream ObtainFile {mode} timed out");
            }
            server.poll(context(), 1).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let records = server
        .model()
        .service_tracking()
        .unwrap()
        .query(0, None, 64)
        .unwrap();
    let uploads: Vec<_> = records
        .iter()
        .filter(|r| r.service == TrackedService::File)
        .collect();
    assert_eq!(uploads.len(), 3);
    assert_eq!(uploads[0].association, uploads[1].association);
    assert_ne!(uploads[1].association, uploads[2].association);
    assert!(uploads.iter().all(|r| r.object_reference == "destination"));
    assert_eq!(
        uploads[0].result,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 9
        }
    );
    assert_eq!(uploads[1].result, ServiceResult::Success);
    assert_eq!(
        uploads[2].result,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 8
        }
    );
    drop(server);
    assert_eq!(
        &*open_store()
            .snapshot(&FilePath::new("destination").unwrap(), 8192)
            .unwrap(),
        std::fs::read(std::path::Path::new(&source).join("data.bin")).unwrap()
    );
}
