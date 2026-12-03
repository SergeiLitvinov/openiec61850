#[path = "tests/conclude.rs"]
mod conclude;
#[path = "tests/deferred.rs"]
mod deferred;
#[path = "tests/files.rs"]
mod files;
use super::*;
use crate::BitString;
use crate::server::ServerServiceResponse;
use crate::services::{decode_get_name_list_request, encode_get_name_list_response};
use crate::variable_access::{
    ObjectName, ReadResponse, VariableAccess, decode_read_request, decode_write_request,
    encode_read_response, encode_write_response,
};
use core::convert::Infallible;
use openiec61850_acse::AssociateDiagnostic;
use openiec61850_osi::{TpktReceiveStatus, TpktTransmitStatus};
use openiec61850_platform::{
    ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
};
use openiec61850_presentation::ContextResultKind;

const BITS: BitString<'static> = BitString {
    unused_bits: 4,
    bytes: &[0xf0],
};

struct Clock;

impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}

#[derive(Default)]
struct Wire {
    bytes: Vec<u8>,
    offset: usize,
    chunk: usize,
}

impl ByteStream for Wire {
    type Error = Infallible;

    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }

    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        if self.offset == self.bytes.len() {
            return Ok(ReceiveStatus::WouldBlock);
        }
        let length = output
            .len()
            .min(self.chunk)
            .min(self.bytes.len() - self.offset);
        output[..length].copy_from_slice(&self.bytes[self.offset..self.offset + length]);
        self.offset += length;
        Ok(ReceiveStatus::Data(length))
    }

    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let length = input.len().min(self.chunk);
        self.bytes.extend_from_slice(&input[..length]);
        Ok(TransmitStatus::Data(length))
    }

    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn context() -> OperationContext<'static> {
    static CLOCK: Clock = Clock;
    static CANCEL: NeverCancel = NeverCancel;
    OperationContext::new(100, &CLOCK, &CANCEL)
}

fn framing() -> TpktStreamLimits {
    TpktStreamLimits {
        maximum_packet_len: 1_024,
        maximum_pending_transmit: 8_192,
    }
}

fn session() -> SessionRunnerConfig {
    SessionRunnerConfig {
        maximum_ssdu_len: 4_096,
        maximum_segment_payload: 128,
        ..SessionRunnerConfig::default()
    }
}

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    ObjectIdentifier::new(arcs.to_vec()).expect("OID")
}

#[test]
fn reconnect_policy_never_replays_state_changes() {
    let policy = ReconnectPolicy {
        maximum_attempts: 4,
        initial_delay: 10,
        maximum_delay: 25,
    };
    assert_eq!(
        policy.decide(0, RetryClass::ReadOnly),
        ReconnectDecision::ReconnectAfter { delay: 10 }
    );
    assert_eq!(
        policy.decide(2, RetryClass::ReadOnly),
        ReconnectDecision::ReconnectAfter { delay: 25 }
    );
    assert_eq!(
        policy.decide(0, RetryClass::StateChanging),
        ReconnectDecision::Stop
    );
    assert_eq!(
        policy.decide(4, RetryClass::ReadOnly),
        ReconnectDecision::Stop
    );
}

#[allow(
    clippy::too_many_lines,
    reason = "one ordered association lifecycle with shared invoke-ID checks"
)]
fn data_set_client_cycle(client: &mut MmsRunner, server: &mut MmsRunner) {
    use crate::variable_access::*;
    fn request(client: &mut MmsRunner, server: &mut MmsRunner) -> Vec<u8> {
        let mut wire = drain(client, 2);
        let Some(MmsEvent::Data(data)) = consume(server, &mut wire, 16) else {
            panic!("expected data-set request");
        };
        data
    }
    fn response(client: &mut MmsRunner, server: &mut MmsRunner, data: &[u8]) -> Vec<u8> {
        server.queue_data::<Infallible>(data).unwrap();
        let mut wire = drain(server, 3);
        let Some(MmsEvent::Data(data)) = consume(client, &mut wire, 16) else {
            panic!("expected data-set response");
        };
        data
    }
    for (name, scope) in [
        (
            ObjectName::AssociationSpecific(b"set"),
            ObjectScope::AssociationSpecific,
        ),
        (
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"LLN0$set",
            },
            ObjectScope::DomainSpecific(b"LD0"),
        ),
    ] {
        let definition = NamedVariableListWithAccess {
            name,
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"LLN0$CF$Cfg",
                },
                alternate_access: Some(AlternateAccess::Index(2)),
            }],
        };
        client
            .queue_define_data_set::<Infallible>(41, 80, &definition)
            .unwrap();
        let data = request(client, server);
        assert_eq!(
            decode_define_named_variable_list_request_with_access(&data).unwrap(),
            (41, definition.clone())
        );
        let mut encoded = Vec::new();
        encode_define_named_variable_list_response(41, &mut encoded);
        let data = response(client, server, &encoded);
        assert!(
            client
                .accept_define_data_set::<Infallible>(&data[..data.len() - 1], 16)
                .is_err()
        );
        client
            .accept_define_data_set::<Infallible>(&data, 16)
            .unwrap();
        assert!(
            client
                .accept_define_data_set::<Infallible>(&data, 16)
                .is_err()
        );

        client
            .queue_data_set_names::<Infallible>(41, 80, scope, None)
            .unwrap();
        let data = request(client, server);
        let (_, directory) = decode_get_name_list_request(&data).unwrap();
        assert_eq!(directory.object_class, ObjectClass::NamedVariableList);
        assert_eq!(directory.object_scope, scope);
        encoded.clear();
        encode_get_name_list_response(41, &[b"set"], false, &mut encoded).unwrap();
        let data = response(client, server, &encoded);
        assert_eq!(
            client.accept_variable_names::<Infallible>(&data, 16, NameListLimits::default()),
            Err(MmsRunnerError::UnexpectedOperation)
        );
        let tiny = NameListLimits {
            max_identifiers: 0,
            ..NameListLimits::default()
        };
        assert!(
            client
                .accept_data_set_names::<Infallible>(&data, 16, tiny)
                .is_err()
        );
        assert_eq!(
            client
                .accept_data_set_names::<Infallible>(&data, 16, NameListLimits::default())
                .unwrap()
                .identifiers,
            [b"set".to_vec()]
        );

        client
            .queue_data_set_attributes::<Infallible>(41, 80, name)
            .unwrap();
        let data = request(client, server);
        assert_eq!(
            decode_get_named_variable_list_attributes_request(&data).unwrap(),
            (41, name)
        );
        let attributes = NamedVariableListAttributesWithAccess {
            deletable: true,
            variables: definition.variables.clone(),
        };
        encoded.clear();
        encode_get_named_variable_list_attributes_response_with_access(
            41,
            &attributes,
            &mut encoded,
        )
        .unwrap();
        let data = response(client, server, &encoded);
        assert_eq!(
            client
                .accept_data_set_attributes::<Infallible>(&data, 16)
                .unwrap(),
            attributes
        );

        let read = ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::VariableListName(name),
        };
        client
            .queue_read::<Infallible>(41, 80, &read, VariableAccessLimits::default())
            .unwrap();
        let data = request(client, server);
        assert_eq!(decode_read_request(&data).unwrap(), (41, read));
        encoded.clear();
        encode_read_response(
            41,
            &ReadResponse {
                results: vec![AccessResult::Success(Data::Integer(42))],
            },
            &mut encoded,
        )
        .unwrap();
        let data = response(client, server, &encoded);
        assert_eq!(
            client
                .accept_read_response::<Infallible>(&data, 16, VariableAccessLimits::default())
                .unwrap(),
            [ReadResult::Success(OwnedData::Integer(42))]
        );

        let delete = DeleteNamedVariableListRequest {
            scope: DeleteScope::Specific,
            names: vec![name],
            domain: None,
        };
        client
            .queue_delete_data_sets::<Infallible>(41, 80, &delete)
            .unwrap();
        let data = request(client, server);
        assert_eq!(
            decode_delete_named_variable_list_request(&data).unwrap(),
            (41, delete.clone())
        );
        let counters = DeleteNamedVariableListResponse {
            number_matched: 1,
            number_deleted: 1,
        };
        encoded.clear();
        encode_delete_named_variable_list_response(41, counters, &mut encoded);
        let data = response(client, server, &encoded);
        assert_eq!(
            client
                .accept_delete_data_sets::<Infallible>(&data, 16)
                .unwrap(),
            counters
        );

        // Expiration never classifies create/delete as safe to replay.
        for (operation, class) in [
            (0, RetryClass::StateChanging),
            (1, RetryClass::StateChanging),
            (2, RetryClass::ReadOnly),
            (3, RetryClass::ReadOnly),
        ] {
            match operation {
                0 => client.queue_define_data_set::<Infallible>(41, 16, &definition),
                1 => client.queue_delete_data_sets::<Infallible>(41, 16, &delete),
                2 => client.queue_data_set_attributes::<Infallible>(41, 16, name),
                _ => client.queue_data_set_names::<Infallible>(41, 16, scope, None),
            }
            .unwrap();
            assert_eq!(
                client.poll_timeouts::<Infallible>(16).unwrap(),
                [ExpiredOperation {
                    invoke_id: 41,
                    retry_class: Some(class)
                }]
            );
            let _ = drain(client, 2);
        }
    }
}

fn variable_directory_pages(client: &mut MmsRunner, server: &mut MmsRunner) {
    let mut marker: Option<Vec<u8>> = None;
    for (name, more) in [
        (b"LLN0$CF$Cfg$pair".as_slice(), true),
        (b"plain_variable".as_slice(), false),
    ] {
        client
            .queue_variable_names::<Infallible>(40, 80, b"LD0", marker.as_deref())
            .unwrap();
        let mut wire = drain(client, 2);
        let Some(MmsEvent::Data(request)) = consume(server, &mut wire, 16) else {
            panic!("expected directory request")
        };
        let (_, decoded) = decode_get_name_list_request(&request).unwrap();
        assert_eq!(decoded.object_class, ObjectClass::NamedVariable);
        assert_eq!(decoded.object_scope, ObjectScope::DomainSpecific(b"LD0"));
        assert_eq!(decoded.continue_after, marker.as_deref());
        let mut response = Vec::new();
        encode_get_name_list_response(40, &[name], more, &mut response).unwrap();
        server.queue_data::<Infallible>(&response).unwrap();
        let mut wire = drain(server, 3);
        let Some(MmsEvent::Data(response)) = consume(client, &mut wire, 16) else {
            panic!("expected directory response")
        };
        assert_eq!(
            client.accept_logical_nodes::<Infallible>(&response, 16, NameListLimits::default()),
            Err(MmsRunnerError::UnexpectedOperation)
        );
        let mut malformed = Vec::new();
        encode_get_name_list_response(40, &[], true, &mut malformed).unwrap();
        assert_eq!(
            client.accept_variable_names::<Infallible>(&malformed, 16, NameListLimits::default()),
            Err(MmsRunnerError::InvalidPagination)
        );
        let page = client
            .accept_variable_names::<Infallible>(&response, 16, NameListLimits::default())
            .unwrap();
        assert_eq!(page.identifiers, [name.to_vec()]);
        marker = page.continue_after;
    }
    assert!(marker.is_none());
    client
        .queue_variable_names::<Infallible>(40, 16, b"LD0", None)
        .unwrap();
    assert_eq!(
        client.poll_timeouts::<Infallible>(16),
        Ok(vec![ExpiredOperation {
            invoke_id: 40,
            retry_class: Some(RetryClass::ReadOnly)
        }])
    );
    let _ = drain(client, 2);
}

fn drain(sender: &mut MmsRunner, chunk: usize) -> Wire {
    let mut wire = Wire {
        chunk,
        ..Wire::default()
    };
    loop {
        match sender
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_transmit(&mut wire, context())
            .expect("transmit")
        {
            TpktTransmitStatus::Progress => {}
            TpktTransmitStatus::Idle => break,
            TpktTransmitStatus::WouldBlock => panic!("wire never blocks"),
        }
    }
    wire
}

fn consume(receiver: &mut MmsRunner, wire: &mut Wire, now: u64) -> Option<MmsEvent> {
    loop {
        if let Some(event) = receiver.process_next::<Infallible>(now).expect("process") {
            return Some(event);
        }
        if receiver
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .expect("receive")
            == TpktReceiveStatus::WouldBlock
        {
            return None;
        }
    }
}

#[test]
fn negotiates_initiate_and_transfers_post_association_data() {
    composed_stack_scenario(false, false, false);
}

#[test]
fn configured_client_with_low_level_server() {
    composed_stack_scenario(true, false, false);
}

#[test]
fn low_level_client_with_configured_server() {
    composed_stack_scenario(false, true, false);
}

#[test]
fn configured_client_and_server() {
    composed_stack_scenario(true, true, false);
}

#[test]
fn mms_profile_release_refusal_then_normal_disconnect() {
    composed_stack_scenario(true, true, true);
}
#[allow(
    clippy::too_many_lines,
    reason = "one ordered scenario proves all six protocol layers and MMS state commitment"
)]
fn composed_stack_scenario(configured_client: bool, configured_server: bool, mms_release: bool) {
    let session_config = if mms_release {
        SessionRunnerConfig {
            give_tokens_prefix: true,
            maximum_segment_payload: 4092,
            ..session()
        }
    } else {
        session()
    };
    let transfer = oid(&[2, 1, 1]);
    let contexts = [
        ContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[2, 2, 1, 0, 1]),
            transfer_syntaxes: vec![transfer.clone()],
        },
        ContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: vec![transfer.clone()],
        },
    ];
    let application_context = oid(&[1, 0, 9506, 2, 3]);
    let request = AssociateRequest {
        application_context: &application_context,
        called: None,
        calling: None,
        authentication: None,
        application_context_names: &[],
        implementation_information: None,
        user_information: &[],
    };
    let initiate = InitiateRequest {
        local_detail_calling: None,
        proposed_max_outstanding_calling: 4,
        proposed_max_outstanding_called: 3,
        proposed_nesting_level: Some(12),
        proposed_version: 1,
        proposed_parameter_cbb: BITS,
        services_supported_calling: BITS,
    };
    let presentation = PresentationLimits {
        max_pdu_size: 4_096,
        ..PresentationLimits::default()
    };
    let mut client = MmsRunner::initiator::<Infallible>(
        0x1111,
        framing(),
        4_096,
        session_config,
        SessionConnectionOptions {
            version: 2,
            session_requirements: Some(2),
            ..SessionConnectionOptions::default()
        },
        presentation,
        None,
        None,
        &contexts,
        1,
        3,
        AcseLimits::default(),
        MmsLimits {
            max_pdu_size: 512,
            ..MmsLimits::default()
        },
        request,
        initiate,
        100,
    )
    .expect("client");
    let mut server = MmsRunner::responder::<Infallible>(
        0x2222,
        framing(),
        4_096,
        session_config,
        presentation,
        1,
        3,
        AcseLimits::default(),
        MmsLimits {
            max_pdu_size: 512,
            ..MmsLimits::default()
        },
        ServerPolicy {
            max_confirmed_pdu_size: 1_024,
            local_detail_called: Some(65_000),
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: Some(8),
            version: 1,
            parameter_cbb: BITS,
            services_supported: BITS,
        },
    )
    .expect("server");
    let config = crate::stack::MmsStackConfig {
        framing: framing(),
        maximum_tsdu_len: 4_096,
        session: session_config,
        presentation,
        mms: MmsLimits {
            max_pdu_size: 512,
            ..MmsLimits::default()
        },
        ..crate::stack::MmsStackConfig::default()
    };
    if configured_client {
        client = config
            .unsecured_initiator::<Infallible>(0x1111, initiate, 100)
            .expect("configured client");
    }
    if configured_server {
        server = config
            .responder::<Infallible>(
                0x2222,
                ServerPolicy {
                    max_confirmed_pdu_size: 1_024,
                    local_detail_called: Some(65_000),
                    max_outstanding_calling: 2,
                    max_outstanding_called: 1,
                    max_nesting_level: Some(8),
                    version: 1,
                    parameter_cbb: BITS,
                    services_supported: BITS,
                },
            )
            .expect("configured server");
    }
    client
        .begin::<Infallible>(None, None, Some(8))
        .expect("begin");

    for (sender_is_client, chunk) in [(true, 2), (false, 3)] {
        let mut wire = if sender_is_client {
            drain(&mut client, chunk)
        } else {
            drain(&mut server, chunk)
        };
        assert_eq!(
            if sender_is_client {
                consume(&mut server, &mut wire, 1)
            } else {
                consume(&mut client, &mut wire, 1)
            },
            None
        );
    }
    let mut request_wire = drain(&mut client, 5);
    assert!(matches!(
        consume(&mut server, &mut request_wire, 1),
        Some(MmsEvent::AssociationRequested { ref negotiated, .. })
            if negotiated.max_outstanding_calling == 2
                && negotiated.max_outstanding_called == 1
                && negotiated.nesting_level == Some(8)
    ));
    assert_eq!(
        server.queue_data::<Infallible>(&[0xa0, 0x00]),
        Err(MmsRunnerError::UnexpectedState)
    );

    let results = [
        ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(transfer.clone()),
            provider_reason: None,
        },
        ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(transfer),
            provider_reason: None,
        },
    ];
    server
        .respond::<Infallible>(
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
        .expect("accept");
    let mut response_wire = drain(&mut server, 7);
    assert!(matches!(
        consume(&mut client, &mut response_wire, 2),
        Some(MmsEvent::Associated(ref negotiated))
            if negotiated.max_outstanding_calling == 2
                && negotiated.max_outstanding_called == 1
                && negotiated.nesting_level == Some(8)
    ));

    let data = [0xa0, 0x03, 0x02, 0x01, 0x07];
    client.queue_data::<Infallible>(&data).expect("queue data");
    let mut data_wire = drain(&mut client, usize::MAX);
    assert_eq!(
        consume(&mut server, &mut data_wire, 3),
        Some(MmsEvent::Data(data.to_vec()))
    );

    let mut oversized_handler_called = false;
    let mut oversized_handler = |_service: ConfirmedService<'_>| {
        oversized_handler_called = true;
        Ok::<_, Infallible>(ServerServiceResponse {
            tag_number: 2,
            constructed: false,
            contents: Vec::new(),
        })
    };
    assert_eq!(
        server.dispatch_confirmed::<Infallible, _>(&vec![0; 513], &mut oversized_handler),
        Err(MmsDispatchError::Runner(MmsRunnerError::PduLimit(512)))
    );
    assert!(!oversized_handler_called);

    client
        .queue_identify::<Infallible>(7, 50)
        .expect("queue Identify");
    let mut identify_wire = drain(&mut client, 4);
    let Some(MmsEvent::Data(identify_request)) = consume(&mut server, &mut identify_wire, 3) else {
        panic!("expected Identify request");
    };
    let mut handler = |service: ConfirmedService<'_>| {
        assert_eq!(service.tag_number, 2);
        Ok::<_, Infallible>(ServerServiceResponse {
            tag_number: 2,
            constructed: true,
            contents: vec![0x80, 1, b'V', 0x81, 1, b'M', 0x82, 1, b'1'],
        })
    };
    server
        .dispatch_confirmed::<Infallible, _>(&identify_request, &mut handler)
        .expect("dispatch Identify");
    let mut identify_response_wire = drain(&mut server, 6);
    let Some(MmsEvent::Data(identify_response)) =
        consume(&mut client, &mut identify_response_wire, 4)
    else {
        panic!("expected Identify response");
    };
    let response = client
        .accept_identify_response::<Infallible>(&identify_response, 10)
        .expect("complete Identify");
    assert_eq!(response.vendor_name, b"V");
    assert_eq!(response.model_name, b"M");
    assert_eq!(response.revision, b"1");
    assert_eq!(client.expire_confirmed::<Infallible>(50), Ok(Vec::new()));

    client
        .queue_logical_devices::<Infallible>(8, 60, None)
        .expect("queue logical devices");
    let mut devices_request_wire = drain(&mut client, 5);
    let Some(MmsEvent::Data(devices_request)) = consume(&mut server, &mut devices_request_wire, 11)
    else {
        panic!("expected logical-device request");
    };
    let (_, request) = decode_get_name_list_request(&devices_request).expect("decode request");
    assert_eq!(request.object_class, ObjectClass::Domain);
    assert_eq!(request.object_scope, ObjectScope::VmdSpecific);
    let mut devices_response = Vec::new();
    encode_get_name_list_response(8, &[b"LD0", b"LD1"], true, &mut devices_response)
        .expect("encode devices");
    server
        .queue_data::<Infallible>(&devices_response)
        .expect("queue devices");
    let mut devices_response_wire = drain(&mut server, 6);
    let Some(MmsEvent::Data(devices_response)) =
        consume(&mut client, &mut devices_response_wire, 12)
    else {
        panic!("expected logical-device response");
    };
    let devices = client
        .accept_logical_devices::<Infallible>(&devices_response, 13, NameListLimits::default())
        .expect("accept devices");
    assert_eq!(devices.identifiers, [b"LD0".to_vec(), b"LD1".to_vec()]);
    assert_eq!(devices.continue_after, Some(b"LD1".to_vec()));

    client
        .queue_logical_nodes::<Infallible>(9, 70, b"LD0", None)
        .expect("queue logical nodes");
    let mut nodes_request_wire = drain(&mut client, 5);
    let Some(MmsEvent::Data(nodes_request)) = consume(&mut server, &mut nodes_request_wire, 14)
    else {
        panic!("expected logical-node request");
    };
    let (_, request) = decode_get_name_list_request(&nodes_request).expect("decode request");
    assert_eq!(request.object_class, ObjectClass::NamedVariable);
    assert_eq!(request.object_scope, ObjectScope::DomainSpecific(b"LD0"));
    let mut nodes_response = Vec::new();
    encode_get_name_list_response(
        9,
        &[b"LLN0$ST$Mod", b"LLN0$MX$Beh", b"XCBR1$ST$Pos"],
        false,
        &mut nodes_response,
    )
    .expect("encode nodes");
    server
        .queue_data::<Infallible>(&nodes_response)
        .expect("queue nodes");
    let mut nodes_response_wire = drain(&mut server, 6);
    let Some(MmsEvent::Data(nodes_response)) = consume(&mut client, &mut nodes_response_wire, 15)
    else {
        panic!("expected logical-node response");
    };
    let nodes = client
        .accept_logical_nodes::<Infallible>(&nodes_response, 16, NameListLimits::default())
        .expect("accept nodes");
    assert_eq!(nodes.logical_nodes, [b"LLN0".to_vec(), b"XCBR1".to_vec()]);
    assert_eq!(nodes.continue_after, None);
    variable_directory_pages(&mut client, &mut server);
    data_set_client_cycle(&mut client, &mut server);
    files::cycle(&mut client, &mut server);

    client
        .queue_identify::<Infallible>(12, 30)
        .expect("queue cancelled operation");
    client
        .cancel_operation::<Infallible>(12)
        .expect("cancel operation");
    client
        .queue_identify::<Infallible>(12, 31)
        .expect("reuse cancelled invoke ID");
    assert_eq!(
        client.poll_timeouts::<Infallible>(31),
        Ok(vec![ExpiredOperation {
            invoke_id: 12,
            retry_class: Some(RetryClass::ReadOnly),
        }])
    );
    let mut cancelled_wire = drain(&mut client, 5);
    assert!(matches!(
        consume(&mut server, &mut cancelled_wire, 16),
        Some(MmsEvent::Data(_))
    ));
    assert!(matches!(
        consume(&mut server, &mut cancelled_wire, 16),
        Some(MmsEvent::Data(_))
    ));
    client
        .queue_write::<Infallible>(
            13,
            32,
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: b"LLN0$ST$Mod$stVal",
                }]),
                values: vec![Data::Boolean(false)],
            },
            VariableAccessLimits::default(),
        )
        .expect("queue expiring Write");
    assert_eq!(
        client.poll_timeouts::<Infallible>(32),
        Ok(vec![ExpiredOperation {
            invoke_id: 13,
            retry_class: Some(RetryClass::StateChanging),
        }])
    );
    let mut expired_write_wire = drain(&mut client, 5);
    assert!(matches!(
        consume(&mut server, &mut expired_write_wire, 16),
        Some(MmsEvent::Data(_))
    ));

    let variable = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$ST$Mod$stVal",
    };
    client
        .queue_read::<Infallible>(
            10,
            80,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![variable]),
            },
            VariableAccessLimits::default(),
        )
        .expect("queue Read");
    let mut read_request_wire = drain(&mut client, 5);
    let Some(MmsEvent::Data(read_request)) = consume(&mut server, &mut read_request_wire, 17)
    else {
        panic!("expected Read request");
    };
    assert_eq!(
        decode_read_request(&read_request).expect("decode Read").0,
        10
    );
    let mut read_response = Vec::new();
    encode_read_response(
        10,
        &ReadResponse {
            results: vec![AccessResult::Success(Data::Structure(vec![
                Data::Integer(1),
                Data::VisibleString(b"on"),
            ]))],
        },
        &mut read_response,
    )
    .expect("encode Read response");
    server
        .queue_data::<Infallible>(&read_response)
        .expect("queue Read response");
    let mut read_response_wire = drain(&mut server, 6);
    let Some(MmsEvent::Data(read_response)) = consume(&mut client, &mut read_response_wire, 18)
    else {
        panic!("expected Read response");
    };
    assert_eq!(
            client
                .accept_read_response::<Infallible>(
                    &read_response,
                    19,
                    VariableAccessLimits::default(),
                )
                .expect("accept Read"),
            [ReadResult::Success(OwnedData::Structure(vec![
                OwnedData::Integer(1),
                OwnedData::VisibleString(b"on".to_vec()),
            ]))]
        );

    client
        .queue_write::<Infallible>(
            11,
            90,
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![variable]),
                values: vec![Data::Boolean(true)],
            },
            VariableAccessLimits::default(),
        )
        .expect("queue Write");
    let mut write_request_wire = drain(&mut client, 5);
    let Some(MmsEvent::Data(write_request)) = consume(&mut server, &mut write_request_wire, 20)
    else {
        panic!("expected Write request");
    };
    assert_eq!(
        decode_write_request(&write_request)
            .expect("decode Write")
            .0,
        11
    );
    let mut write_response = Vec::new();
    encode_write_response(11, &[WriteResult::Success], &mut write_response);
    server
        .queue_data::<Infallible>(&write_response)
        .expect("queue Write response");
    let mut write_response_wire = drain(&mut server, 6);
    let Some(MmsEvent::Data(write_response)) = consume(&mut client, &mut write_response_wire, 21)
    else {
        panic!("expected Write response");
    };
    assert_eq!(
        client.accept_write_response::<Infallible>(
            &write_response,
            22,
            VariableAccessLimits::default(),
        ),
        Ok(vec![WriteResult::Success])
    );

    if mms_release {
        client.begin_release::<Infallible>(None).unwrap();
        let mut request = drain(&mut client, 2);
        assert_eq!(
            consume(&mut server, &mut request, 22),
            Some(MmsEvent::ReleaseRequested { reason: None })
        );
        server
            .respond_release::<Infallible>(Some(ReleaseResponseReason::NotFinished))
            .unwrap();
        let mut refusal = drain(&mut server, 1);
        assert_eq!(
            consume(&mut client, &mut refusal, 22),
            Some(MmsEvent::ReleaseRefused)
        );
        client.queue_identify::<Infallible>(97, 50).unwrap();
        let mut request = drain(&mut client, 2);
        assert!(matches!(
            consume(&mut server, &mut request, 22),
            Some(MmsEvent::Data(_))
        ));
        client.cancel_operation::<Infallible>(97).unwrap();
        conclude::cycle(&mut client, &mut server);
    }
    client
        .begin_release::<Infallible>(Some(ReleaseRequestReason::Normal))
        .expect("begin release");
    let mut release_request_wire = drain(&mut client, 4);
    assert_eq!(
        consume(&mut server, &mut release_request_wire, 23),
        Some(MmsEvent::ReleaseRequested {
            reason: Some(ReleaseRequestReason::Normal),
        })
    );
    server
        .respond_release::<Infallible>(Some(ReleaseResponseReason::Normal))
        .expect("respond release");
    let mut release_response_wire = drain(&mut server, 4);
    assert_eq!(
        consume(&mut client, &mut release_response_wire, 24),
        Some(MmsEvent::Released)
    );
    assert_eq!(
        client.queue_data::<Infallible>(&data),
        Err(MmsRunnerError::UnexpectedState)
    );
    assert_eq!(
        server.queue_data::<Infallible>(&data),
        Err(MmsRunnerError::UnexpectedState)
    );
}
