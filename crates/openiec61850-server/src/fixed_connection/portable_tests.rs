//! Injected client/server exchange without OS I/O; local evidence, not independent acceptance.
use super::FixedMmsServerConnection;
use crate::fixed_model::{FixedMmsModel, FixedModelLimits, FixedVariable};
use alloc::{collections::VecDeque, rc::Rc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    convert::Infallible,
};
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::connection::{
    ClientConnectOptions, MmsClientConnect, MmsConnection, MmsPumpStatus,
};
use openiec61850_mms::runner::MmsEvent;
use openiec61850_mms::{
    BitString, InitiateRequest,
    client::{MmsClient, MmsClientEvent, MmsClientState},
    runner::{OwnedData, ReadResult},
    server::ServerPolicy,
    stack::MmsStackConfig,
    variable_access::{VariableAccessLimits, WriteResult},
};
use openiec61850_platform::{
    ByteStream, MonotonicClock, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus,
    TransmitStatus,
};
use openiec61850_presentation::{ContextResult, ContextResultKind};

#[path = "portable_tests/directory_pressure.rs"]
mod directory_pressure;
#[path = "portable_tests/status_pressure.rs"]
mod status_pressure;
#[path = "portable_tests/transport_loss.rs"]
mod transport_loss;

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    OperationContext::new(100, &Clock, &NeverCancel)
}
struct Pipe {
    input: Rc<RefCell<VecDeque<u8>>>,
    output: Rc<RefCell<VecDeque<u8>>>,
    drops: Rc<Cell<usize>>,
    block_transmit: Rc<Cell<bool>>,
    receive_calls: Rc<Cell<usize>>,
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
        self.receive_calls.set(self.receive_calls.get() + 1);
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
        if self.block_transmit.get() {
            return Ok(TransmitStatus::WouldBlock);
        }
        let count = input.len().min(2);
        self.output.borrow_mut().extend(&input[..count]);
        Ok(TransmitStatus::Data(count))
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
fn model() -> FixedMmsModel {
    let mut encoded_value = Vec::new();
    openiec61850_mms::data::encode_data(
        &openiec61850_mms::data::Data::Boolean(false),
        &mut encoded_value,
    )
    .unwrap();
    FixedMmsModel::new_variables(
        b"portable",
        b"ied",
        b"0",
        vec![FixedVariable {
            domain: b"LD".to_vec(),
            item: b"LLN0$ST$Mod$stVal".to_vec(),
            encoded_value,
        }],
        FixedModelLimits::default(),
    )
    .unwrap()
}
type PendingPair = (MmsClient<Pipe>, Pipe, Rc<Cell<usize>>, Rc<Cell<usize>>);
fn pending() -> PendingPair {
    pending_with_peer(None)
}
fn pending_with_peer(peer: Option<u32>) -> PendingPair {
    let server_drops = Rc::new(Cell::new(0));
    let client_input = Rc::new(RefCell::new(VecDeque::new()));
    let server_input = Rc::new(RefCell::new(VecDeque::new()));
    let drops = Rc::new(Cell::new(0));
    let client_stream = Pipe {
        input: client_input.clone(),
        output: server_input.clone(),
        drops: drops.clone(),
        block_transmit: Rc::default(),
        receive_calls: Rc::default(),
    };
    let server_stream = Pipe {
        input: server_input,
        output: client_input,
        drops: server_drops.clone(),
        block_transmit: Rc::default(),
        receive_calls: Rc::default(),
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
                local_detail_calling: peer,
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
    let client = MmsClient::new(
        MmsClientConnect::new(client_stream, runner, ClientConnectOptions::default(), 80).unwrap(),
    );
    (client, server_stream, drops, server_drops)
}
fn pair() -> (
    MmsClient<Pipe>,
    FixedMmsServerConnection<Pipe>,
    Rc<Cell<usize>>,
) {
    pair_with_peer(None)
}
fn pair_with_peer(
    peer: Option<u32>,
) -> (
    MmsClient<Pipe>,
    FixedMmsServerConnection<Pipe>,
    Rc<Cell<usize>>,
) {
    pair_with_server_config(peer, MmsStackConfig::default())
}

fn pair_with_server_config(
    peer: Option<u32>,
    config: MmsStackConfig,
) -> (
    MmsClient<Pipe>,
    FixedMmsServerConnection<Pipe>,
    Rc<Cell<usize>>,
) {
    let (mut client, server_stream, drops, _) = pending_with_peer(peer);
    let bits = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };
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
    let mut server =
        FixedMmsServerConnection::new(MmsConnection::new(server_stream, runner), model());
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
                .connection_mut()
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

#[test]
fn denied_obtain_file_records_destination_without_opening_reverse_request() {
    use crate::authorization::{AuthenticationEvidence, AuthorizationSubject, DenyAll};
    use crate::files::{FileService, FileServiceLimits, MemoryFileStore};
    use crate::report_control::AssociationId;
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};
    use alloc::boxed::Box;
    use openiec61850_mms::file_service::{FileLimits, FileName};

    let (mut client, server, _) = pair_with_peer(Some(256));
    let (mut connection, mut model) = server.into_parts();
    let owner = AssociationId(7);
    let subject = AuthorizationSubject {
        association: owner,
        principal: None,
        evidence: AuthenticationEvidence {
            acse: false,
            tls: false,
        },
    };
    model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(2, 128).unwrap()),
            FileServiceLimits::default(),
        )
        .unwrap(),
    );
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    let id = client
        .obtain_file(
            &FileName {
                components: vec![b"private-source"],
            },
            &FileName {
                components: vec![b"destination"],
            },
            FileLimits::default(),
            90,
        )
        .unwrap();
    for _ in 0..1000 {
        model
            .pump_connection_authorized(&mut connection, context(), 1, subject, &DenyAll)
            .unwrap();
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            MmsClientEvent::Negative { invoke_id, .. } => {
                assert_eq!(invoke_id, id);
                assert!(
                    model
                        .files
                        .as_ref()
                        .unwrap()
                        .upload_destination(owner)
                        .is_none()
                );
                let records = model
                    .service_tracking()
                    .unwrap()
                    .query(0, Some(owner), 4)
                    .unwrap();
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].object_reference, "destination");
                assert_eq!(
                    records[0].result,
                    ServiceResult::Failure {
                        error_class: 11,
                        error_code: 6
                    }
                );
                return;
            }
            event => panic!("unexpected event: {event:?}"),
        }
    }
    panic!("the denied upload did not complete");
}

#[test]
fn obtain_file_budget_refusal_records_failure_without_starting_upload() {
    use crate::files::{FileService, FileServiceLimits, MemoryFileStore};
    use crate::report_control::AssociationId;
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    use alloc::boxed::Box;
    use openiec61850_mms::file_service::{FileLimits, FileName};

    let maximum = 8;
    let (mut client, server, _) = pair_with_peer(Some(maximum));
    let (mut connection, mut model) = server.into_parts();
    let owner = AssociationId(7);
    model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(2, 128).unwrap()),
            FileServiceLimits::default(),
        )
        .unwrap(),
    );
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    assert_eq!(
        connection.runner_mut().server_transmit_pdu_limit(),
        maximum as usize
    );
    let id = client
        .obtain_file(
            &FileName {
                components: vec![b"source"],
            },
            &FileName {
                components: vec![b"destination"],
            },
            FileLimits::default(),
            90,
        )
        .unwrap();
    assert!(FileService::check_upload_completion_budget(id, maximum as usize).is_err());
    let error = (0..1000)
        .find_map(|_| {
            client.poll(context(), 1).unwrap();
            model
                .pump_connection_association(&mut connection, context(), 1, owner)
                .err()
        })
        .expect("the server refuses the response budget");
    assert!(
        matches!(
            error,
            super::FixedConnectionError::Dispatch(super::MmsDispatchError::Dispatch(
                openiec61850_mms::server::DispatchError::Handler(super::FixedModelError::File(
                    openiec61850_mms::file_service::FileError::ResourceLimitExceeded {
                        resource: "upload outgoing PDU bytes",
                        limit: 8,
                    }
                ))
            ))
        ),
        "{error:?}"
    );
    assert!(
        model
            .files
            .as_ref()
            .unwrap()
            .upload_destination(owner)
            .is_none()
    );
    assert!(connection.runner_mut().prepared_server_output().is_none());
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].service, TrackedService::File);
    assert_eq!(records[0].object_reference, "destination");
    assert_eq!(
        records[0].result,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 9
        }
    );
}

#[test]
fn impossible_deferred_response_is_rejected_before_retaining_output() {
    use super::{FixedConnectionError, MmsDispatchError};
    use openiec61850_mms::file_service as wire;
    use openiec61850_mms::runner::MmsRunnerError;

    let mut config = MmsStackConfig::default();
    config.framing.maximum_packet_len = 1024;
    config.framing.maximum_pending_transmit = 1024;
    let (_client, mut server, _) = pair_with_server_config(None, config);
    let receives = server.connection.stream().receive_calls.clone();
    let runner = server.connection.runner_mut();
    let mut request = Vec::new();
    wire::encode_file_read_request(7, 3, &mut request);
    runner
        .begin_deferred_request::<Infallible>(&request)
        .unwrap();

    let mut response = Vec::new();
    wire::encode_file_read_response(
        7,
        wire::FileReadResponse {
            data: &[0x55; 1024],
            more_follows: false,
        },
        &mut response,
    );
    assert!(response.len() < runner.server_transmit_pdu_limit());
    let budget = runner.server_framed_transmit_pdu_limit();
    let before = receives.get();
    assert!(matches!(
        super::queue_upload(&mut server.connection, crate::files::UploadAction::Complete(response)),
        Err(FixedConnectionError::Dispatch(MmsDispatchError::Runner(MmsRunnerError::PduLimit(limit))))
            if limit == budget
    ));
    assert_eq!(receives.get(), before);
    let runner = server.connection.runner_mut();
    assert!(runner.prepared_server_output().is_none());
    runner
        .respond_deferred_cancel_retained::<Infallible>(7, true)
        .unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn fixed_server_retains_reverse_final_and_cancel_packets_without_receiving() {
    use crate::files::UploadAction;
    use openiec61850_mms::error_pdu::encode_cancel_response;
    use openiec61850_mms::file_service as wire;
    use openiec61850_mms::runner::PreparedServerOutputKind::{Cancel, Request, Response};
    for kind in [Request, Response, Cancel] {
        let (_client, mut server, _) = pair();
        let blocked = server.connection.stream().block_transmit.clone();
        let receives = server.connection.stream().receive_calls.clone();
        blocked.set(true);
        let runner = server.connection.runner_mut();
        let mut request = Vec::new();
        wire::encode_file_read_request(7, 3, &mut request);
        runner
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
        let budget = runner.server_framed_transmit_pdu_limit();
        if kind != Cancel {
            let mut oversized = Vec::new();
            let action = if kind == Request {
                let name = vec![b'a'; budget];
                wire::encode_file_open_request(
                    7,
                    &wire::FileName {
                        components: vec![&name],
                    },
                    0,
                    wire::FileLimits {
                        max_component_length: budget,
                        ..wire::FileLimits::default()
                    },
                    &mut oversized,
                )
                .unwrap();
                UploadAction::Request(oversized)
            } else {
                wire::encode_file_read_response(
                    7,
                    wire::FileReadResponse {
                        data: &vec![0x55; budget],
                        more_follows: false,
                    },
                    &mut oversized,
                );
                UploadAction::Complete(oversized)
            };
            assert!(matches!(
                super::queue_upload(&mut server.connection, action),
                Err(super::FixedConnectionError::Dispatch(
                    openiec61850_mms::runner::MmsDispatchError::Runner(
                        openiec61850_mms::runner::MmsRunnerError::PduLimit(limit)
                    )
                )) if limit == budget
            ));
        }
        let runner = server.connection.runner_mut();
        assert!(runner.prepared_server_output().is_none());
        while runner.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
        let bytes = if kind == Request {
            request.clone()
        } else if kind == Cancel {
            let mut response = Vec::new();
            encode_cancel_response(7, &mut response);
            response
        } else {
            let mut response = Vec::new();
            wire::encode_file_read_response(
                7,
                wire::FileReadResponse {
                    data: &[0x55],
                    more_follows: false,
                },
                &mut response,
            );
            response
        };
        match kind {
            Request => {
                super::queue_upload(&mut server.connection, UploadAction::Request(bytes.clone()))
                    .unwrap();
            }
            Response => super::queue_upload(
                &mut server.connection,
                UploadAction::Complete(bytes.clone()),
            )
            .unwrap(),
            Cancel => assert!(
                runner
                    .respond_deferred_cancel_retained::<Infallible>(7, true)
                    .is_err()
            ),
        }
        assert_eq!(
            server.connection.runner_mut().prepared_server_output_kind(),
            Some(kind)
        );
        assert_eq!(
            server.connection.runner_mut().prepared_server_output(),
            Some(bytes.as_slice())
        );
        let before = receives.get();
        for _ in 0..3 {
            assert_eq!(
                server.pump(context(), 1).unwrap(),
                MmsPumpStatus::WouldBlock
            );
            assert_eq!(
                server.connection.runner_mut().prepared_server_output(),
                Some(bytes.as_slice())
            );
        }
        assert_eq!(receives.get(), before);
        blocked.set(false);
        let mut admitted = false;
        for _ in 0..30000 {
            assert_eq!(server.pump(context(), 1).unwrap(), MmsPumpStatus::Progress);
            assert_eq!(receives.get(), before);
            if server
                .connection
                .runner_mut()
                .prepared_server_output()
                .is_none()
            {
                admitted = true;
                break;
            }
        }
        assert!(admitted, "original packet eventually admitted");
    }
}

#[test]
fn portable_connected_server_dispatches_correlated_ied_read_write_readback() {
    use openiec61850_mms::{IedClient, data::Data, data_reference::DataReference};
    let (client, mut server, drops) = pair();
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let reference = DataReference::parse("LD/LLN0.Mod.stVal", "ST".parse().unwrap(), 255).unwrap();
    let mut phase = 0;
    let mut id = client.read_value(&reference, 70).unwrap();
    for _ in 0..30000 {
        server.pump(context(), 1).unwrap();
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Read { invoke_id, results } => {
                assert_eq!(invoke_id, id);
                assert_eq!(
                    results,
                    vec![ReadResult::Success(OwnedData::Boolean(phase == 2))]
                );
                if phase == 2 {
                    assert_eq!(drops.get(), 0);
                    return;
                }
                assert_eq!(phase, 0);
                phase = 1;
                id = client
                    .write_value(&reference, Data::Boolean(true), 70)
                    .unwrap();
            }
            MmsClientEvent::Write { invoke_id, results } => {
                assert_eq!(phase, 1);
                assert_eq!(invoke_id, id);
                assert_eq!(results, vec![WriteResult::Success]);
                phase = 2;
                id = client.read_value(&reference, 70).unwrap();
            }
            MmsClientEvent::WouldBlock | MmsClientEvent::Progress => {}
            _ => panic!("unexpected portable server event"),
        }
    }
    panic!("portable IED server exchange did not complete");
}

fn enable_gi_report(model: &mut FixedMmsModel, buffered: bool) {
    use crate::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
    use openiec61850_mms::variable_access::{
        ObjectName, VariableAccess, WriteRequest, decode_write_response_with_limits,
        encode_write_request_with_limits,
    };
    model.set_utc_time([0x65, 0, 0, 0, 0, 0, 0, 0]);
    model
        .data_sets_mut()
        .define_static("LD/LLN0$events".into(), vec!["LD/LLN0$ST$Mod$stVal".into()])
        .unwrap();
    let item = if buffered {
        &b"LLN0$BR$events"[..]
    } else {
        &b"LLN0$RP$events"[..]
    };
    model
        .add_report_control(
            b"LD",
            item,
            ReportConfig {
                report_id: if buffered {
                    "LD/LLN0$BR$events"
                } else {
                    "LD/LLN0$RP$events"
                }
                .into(),
                data_set: "LD/LLN0$events".into(),
                class: if buffered {
                    ReportClass::Buffered
                } else {
                    ReportClass::Unbuffered
                },
                configuration_revision: 1,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            ReportLimits::default(),
        )
        .unwrap();
    for attribute in [&b"$RptEna"[..], &b"$GI"[..]] {
        let mut name = item.to_vec();
        name.extend_from_slice(attribute);
        let mut request = Vec::new();
        encode_write_request_with_limits(
            7,
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: &name,
                }]),
                values: vec![openiec61850_mms::data::Data::Boolean(true)],
            },
            VariableAccessLimits::default(),
            &mut request,
        )
        .unwrap();
        let response = model.dispatch(&request).unwrap();
        assert_eq!(
            decode_write_response_with_limits(&response, VariableAccessLimits::default())
                .unwrap()
                .1,
            vec![WriteResult::Success]
        );
    }
}

#[test]
fn report_queue_pressure_preserves_original_gi_and_drains_before_reading() {
    report_pressure(false);
}

#[test]
fn buffered_report_queue_pressure_preserves_original_gi_and_drains_before_reading() {
    report_pressure(true);
}

fn report_pressure(buffered: bool) {
    let (_client, mut server, _) = pair();
    enable_gi_report(&mut server.model, buffered);
    let owner = crate::report_control::AssociationId(0);
    assert!(matches!(
        server.model.poll_report(owner, 1, 1, |_, _| true),
        Err(crate::fixed_model::FixedModelError::ResourceLimit(_))
    ));
    let original = server
        .model
        .poll_report(owner, 1, 4096, |_, _| true)
        .unwrap()
        .unwrap();
    let blocked = server.connection.stream().block_transmit.clone();
    let receives = server.connection.stream().receive_calls.clone();
    blocked.set(true);
    while server
        .connection
        .runner_mut()
        .queue_data::<Infallible>(&[0xa1, 0])
        .is_ok()
    {}
    let before = receives.get();
    for _ in 0..3 {
        assert_eq!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::WouldBlock
        );
        assert_eq!(receives.get(), before);
        assert_eq!(
            server
                .model
                .poll_report(owner, 1, 4096, |_, _| true)
                .unwrap(),
            Some(original.clone())
        );
    }
    let expired = OperationContext::new(0, &Clock, &NeverCancel);
    assert!(server.pump(expired, 1).is_err());
    assert_eq!(receives.get(), before);
    assert_eq!(
        server
            .model
            .poll_report(owner, 1, 4096, |_, _| true)
            .unwrap(),
        Some(original.clone())
    );
    blocked.set(false);
    let mut admitted = false;
    for _ in 0..30000 {
        server.pump(context(), 1).unwrap();
        let pending = server
            .model
            .poll_report(owner, 1, 4096, |_, _| true)
            .unwrap();
        if let Some(bytes) = pending {
            assert_eq!(bytes, original);
            assert_eq!(receives.get(), before);
        } else {
            admitted = true;
            break;
        }
    }
    assert!(
        admitted,
        "GI eventually admitted without a second GI trigger"
    );
    assert!(
        server
            .model
            .poll_report(owner, 1, 4096, |_, _| true)
            .unwrap()
            .is_none()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One negotiated connection proves directional rejection and subsequent reverse transfer without reconnect"
)]
fn reverse_upload_unfittable_source_is_correlated_and_next_transfer_completes_on_original_connection()
 {
    use crate::files::{FilePath, FileService, FileServiceLimits, MemoryFileStore};
    use crate::report_control::AssociationId;
    use crate::service_tracking::{
        ServiceResult as AuditResult, ServiceTrackingLimits, TrackedService,
    };
    use openiec61850_mms::{
        client::ServiceResult,
        file_service::{self as wire, FileSourceRequest as Q, FileSourceResponse as R},
    };
    let (mut client, mut server, _) = pair_with_peer(Some(32));
    server
        .model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    assert_eq!(
        server
            .connection_mut()
            .runner_mut()
            .server_transmit_pdu_limit(),
        32
    );
    server.model.set_file_service(
        FileService::new(
            alloc::boxed::Box::new(MemoryFileStore::new(8, 512).unwrap()),
            FileServiceLimits {
                file_bytes: 128,
                snapshot_bytes: 256,
                ..FileServiceLimits::default()
            },
        )
        .unwrap(),
    );
    let large = [b'a'; 80];
    let destination = wire::FileName {
        components: vec![b"destination"],
    };
    let original = client
        .obtain_file(
            &wire::FileName {
                components: vec![&large],
            },
            &destination,
            wire::FileLimits::default(),
            70,
        )
        .unwrap();
    let mut rejected = false;
    for _ in 0..30000 {
        server.pump(context(), 1).unwrap();
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Negative { invoke_id, .. } => {
                assert_eq!(invoke_id, original);
                rejected = true;
                break;
            }
            MmsClientEvent::FileSourceRequest { .. } => {
                panic!("oversized reverse Open must not be transmitted")
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            event => panic!("Unexpected rejection event: {event:?}"),
        }
    }
    assert!(rejected);
    let name = FilePath::new("destination").unwrap();
    assert!(
        server
            .model
            .files
            .as_mut()
            .unwrap()
            .storage()
            .snapshot(&name, 128)
            .is_err()
    );
    let rejected_upload = client
        .obtain_file(
            &wire::FileName {
                components: vec![b"source"],
            },
            &destination,
            wire::FileLimits::default(),
            70,
        )
        .unwrap();
    let mut completed_rejection = false;
    for _ in 0..30000 {
        server.pump(context(), 1).unwrap();
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::FileSourceRequest {
                invoke_id,
                request: Q::Open { .. },
            } => {
                assert_eq!(invoke_id, 1);
                assert!(client.reject_file_source(invoke_id + 1, 1).is_err());
                client.reject_file_source(invoke_id, 1).unwrap();
            }
            MmsClientEvent::Negative { invoke_id, .. } => {
                assert_eq!(invoke_id, rejected_upload);
                completed_rejection = true;
                break;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            event => panic!("Unexpected reverse reject event: {event:?}"),
        }
    }
    assert!(completed_rejection);
    let next = client
        .obtain_file(
            &wire::FileName {
                components: vec![b"source"],
            },
            &destination,
            wire::FileLimits::default(),
            70,
        )
        .unwrap();
    assert_ne!(next, original);
    let mut phase = 0;
    let mut complete = false;
    for _ in 0..30000 {
        server.pump(context(), 1).unwrap();
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::FileSourceRequest { invoke_id, request } => {
                let response = match request {
                    Q::Open {
                        components,
                        position,
                    } => {
                        assert_eq!(phase, 0);
                        assert_eq!(invoke_id, 2);
                        assert_eq!(components, vec![b"source".to_vec()]);
                        assert_eq!(position, 0);
                        R::Open(wire::FileOpenResponse {
                            frsm_id: 17,
                            attributes: wire::FileAttributes {
                                size: 4,
                                last_modified: None,
                            },
                        })
                    }
                    Q::Read(handle) => {
                        assert_eq!(phase, 1);
                        assert_eq!(handle, 17);
                        R::Read(wire::FileReadResponse {
                            data: b"data",
                            more_follows: false,
                        })
                    }
                    Q::Close(handle) => {
                        assert_eq!(phase, 2);
                        assert_eq!(handle, 17);
                        R::Close
                    }
                };
                assert!(
                    server
                        .model
                        .files
                        .as_mut()
                        .unwrap()
                        .storage()
                        .snapshot(&name, 128)
                        .is_err()
                );
                client.respond_file_source(invoke_id, response).unwrap();
                phase += 1;
            }
            MmsClientEvent::Service { invoke_id, result } => {
                assert_eq!(invoke_id, next);
                assert!(matches!(result, ServiceResult::FileObtained));
                assert_eq!(phase, 3);
                complete = true;
                break;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            event => panic!("Unexpected transfer event: {event:?}"),
        }
    }
    assert!(complete);
    assert_eq!(
        server
            .model
            .files
            .as_mut()
            .unwrap()
            .storage()
            .snapshot(&name, 128)
            .unwrap()
            .as_ref(),
        b"data"
    );
    let abandoned = wire::FileName {
        components: vec![b"abandoned"],
    };
    client
        .obtain_file(
            &wire::FileName {
                components: vec![b"source"],
            },
            &abandoned,
            wire::FileLimits::default(),
            70,
        )
        .unwrap();
    let mut reverse_open = false;
    for _ in 0..30000 {
        server.pump(context(), 2).unwrap();
        match client.poll(context(), 2).unwrap() {
            MmsClientEvent::FileSourceRequest {
                request: Q::Open { .. },
                ..
            } => {
                reverse_open = true;
                break;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            event => panic!("Unexpected abandoned upload event: {event:?}"),
        }
    }
    assert!(reverse_open);
    assert!(server.pump(context(), 30_002).is_err());
    let owner = AssociationId(0);
    server.model.disconnect(owner);
    server.model.disconnect(owner);
    let records = server
        .model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    assert_eq!(records.len(), 4);
    assert!(
        records
            .iter()
            .all(|record| record.service == TrackedService::File)
    );
    assert_eq!(records[0].object_reference, "destination");
    assert!(matches!(records[0].result, AuditResult::Failure { .. }));
    assert_eq!(records[1].object_reference, "destination");
    assert_eq!(
        records[1].result,
        AuditResult::Failure {
            error_class: 11,
            error_code: 0
        }
    );
    assert_eq!(records[2].object_reference, "destination");
    assert_eq!(records[2].result, AuditResult::Success);
    assert_eq!(records[3].object_reference, "abandoned");
    assert_eq!(
        records[3].result,
        AuditResult::Failure {
            error_class: 10,
            error_code: 0
        }
    );
    assert!(
        server
            .model
            .files
            .as_mut()
            .unwrap()
            .storage()
            .snapshot(&FilePath::new("abandoned").unwrap(), 128)
            .is_err()
    );
}

struct Listener(RefCell<Option<Pipe>>);
impl openiec61850_platform::ByteListener for Listener {
    type Stream = Pipe;
    type Error = Infallible;
    fn local_address(&self) -> Option<core::net::SocketAddr> {
        None
    }
    fn accept(&self) -> Result<openiec61850_platform::AcceptStatus<Pipe>, Infallible> {
        Ok(self.0.borrow_mut().take().map_or(
            openiec61850_platform::AcceptStatus::WouldBlock,
            openiec61850_platform::AcceptStatus::Accepted,
        ))
    }
}
#[derive(Default)]
struct Application {
    deny_write: bool,
    factories: usize,
    authentications: usize,
}
impl crate::authorization::AuthorizationPolicy for Application {
    fn authorize(
        &self,
        request: crate::authorization::AuthorizationRequest<'_>,
    ) -> crate::authorization::AuthorizationDecision {
        use crate::authorization::{
            AuthorizationDecision, AuthorizationDenyReason, AuthorizedService,
        };
        if self.deny_write && request.service == AuthorizedService::Write {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        } else {
            AuthorizationDecision::Permit
        }
    }
}
impl crate::fixed_server::FixedServerApplication<Pipe> for Application {
    fn responder(
        &mut self,
        _peer: PeerMetadata,
    ) -> Result<
        openiec61850_mms::runner::MmsRunner,
        openiec61850_mms::runner::MmsRunnerError<Infallible>,
    > {
        self.factories += 1;
        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        };
        MmsStackConfig::default().responder(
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
    }
    fn authenticate(&mut self, _stream: &Pipe) -> Option<crate::fixed_server::ServerIdentity> {
        self.authentications += 1;
        Some(crate::fixed_server::ServerIdentity::anonymous())
    }
}
fn server(stream: Pipe) -> crate::IedServer<Listener, Application> {
    use crate::{
        IedServer,
        fixed_server::{FixedMmsServer, FixedServerLimits},
    };
    use openiec61850_mms::connection::MmsListener;
    use openiec61850_platform::AdmissionLimits;
    let fixed = FixedMmsServer::new(
        MmsListener::new(Listener(RefCell::new(Some(stream)))),
        model(),
        Application::default(),
        FixedServerLimits {
            admission: AdmissionLimits {
                max_connections: 2,
                max_handshakes: 1,
                max_buffered_octets: 4096,
            },
            buffered_octets_per_connection: 1024,
            handshake_timeout_ms: 70,
            association_timeout_ms: 90,
            close_timeout_ms: 10,
        },
    )
    .unwrap();
    IedServer::from_fixed(fixed)
}
#[test]
fn portable_ied_listener_preserves_authorization_quotas_and_shutdown_cleanup() {
    use openiec61850_mms::{IedClient, data::Data, data_reference::DataReference};
    use openiec61850_platform::AdmissionSnapshot;
    let (client, stream, _client_drops, server_drops) = pending();
    let mut server = server(stream);
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    for _ in 0..10000 {
        server.poll(context(), 1).unwrap();
        if matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Associated
        ) {
            break;
        }
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(
        server.usage(),
        AdmissionSnapshot {
            connections: 1,
            handshakes: 0,
            buffered_octets: 1024
        }
    );
    assert_eq!(server.application_mut().factories, 1);
    assert_eq!(server.application_mut().authentications, 1);
    let reference = DataReference::parse("LD/LLN0.Mod.stVal", "ST".parse().unwrap(), 255).unwrap();
    server.application_mut().deny_write = true;
    let denied = client
        .write_value(&reference, Data::Boolean(true), 70)
        .unwrap();
    let mut saw_denial = false;
    for _ in 0..10000 {
        server.poll(context(), 1).unwrap();
        if let MmsClientEvent::Write { invoke_id, results } = client.poll(context(), 1).unwrap() {
            assert_eq!(invoke_id, denied);
            assert!(matches!(results.as_slice(), [WriteResult::Failure(_)]));
            saw_denial = true;
            break;
        }
    }
    assert!(saw_denial);
    assert_eq!(
        server.read_value(&reference),
        openiec61850_mms::variable_access::AccessResult::Success(Data::Boolean(false))
    );
    server.application_mut().deny_write = false;
    let allowed = client
        .write_value(&reference, Data::Boolean(true), 70)
        .unwrap();
    let mut saw_commit = false;
    for _ in 0..10000 {
        server.poll(context(), 1).unwrap();
        if let MmsClientEvent::Write { invoke_id, results } = client.poll(context(), 1).unwrap() {
            assert_eq!(invoke_id, allowed);
            assert_eq!(results, vec![WriteResult::Success]);
            saw_commit = true;
            break;
        }
    }
    assert!(saw_commit);
    assert_eq!(
        server.read_value(&reference),
        openiec61850_mms::variable_access::AccessResult::Success(Data::Boolean(true))
    );
    server.begin_shutdown(1);
    for _ in 0..10 {
        server.poll(context(), 1).unwrap();
    }
    assert_eq!(
        server.usage(),
        AdmissionSnapshot {
            connections: 0,
            handshakes: 0,
            buffered_octets: 0
        }
    );
    assert_eq!(server_drops.get(), 1);
    assert_eq!(
        server.read_value(&reference),
        openiec61850_mms::variable_access::AccessResult::Success(Data::Boolean(true))
    );
}
