//! Original fragmented wire tests for directional deferred service admission.
use super::*;
use crate::file_service::{self as file, FileLimits, FileReadResponse};
use crate::variable_access::type_description::TypeLimits;

struct CountedReply {
    bytes: Vec<u8>,
    calls: usize,
}
impl crate::server::ConfirmedPduHandler for CountedReply {
    type Error = Infallible;
    fn handle_pdu(&mut self, _: &[u8]) -> Result<Vec<u8>, Infallible> {
        self.calls += 1;
        Ok(self.bytes.clone())
    }
}

#[test]
fn service_handler_receives_framed_budget_and_oversized_reply_releases_invoke() {
    use crate::server::{
        ConfirmedServiceHandler, DispatchError, ServerError, ServerServiceResponse,
    };

    struct Handler(Option<ServerServiceResponse>, usize);
    impl ConfirmedServiceHandler for Handler {
        type Error = Infallible;
        fn handle(&mut self, _: ConfirmedService<'_>) -> Result<ServerServiceResponse, Infallible> {
            panic!("expected budget-aware callback")
        }
        fn handle_with_response_limit(
            &mut self,
            request: ConfirmedPdu<'_>,
            maximum: usize,
        ) -> Result<ServerServiceResponse, Infallible> {
            assert_eq!(request.invoke_id, 7);
            self.1 = maximum;
            Ok(self.0.take().unwrap())
        }
    }
    let mut config = crate::stack::MmsStackConfig::default();
    config.framing.maximum_packet_len = 256;
    config.framing.maximum_pending_transmit = 256;
    let (_, mut server) = pair_with_config(4096, 4096, config);
    let maximum = server.server_framed_transmit_pdu_limit();
    let request = read_request(7);
    let mut handler = Handler(
        Some(ServerServiceResponse {
            tag_number: 4,
            constructed: true,
            contents: vec![0; 256],
        }),
        0,
    );
    assert!(matches!(
        server.dispatch_confirmed::<Infallible, _>(&request, &mut handler),
        Err(MmsDispatchError::Dispatch(DispatchError::Server(ServerError::ConfirmedPduLimit(limit))))
            if limit == maximum
    ));
    assert_eq!(handler.1, maximum);
    assert!(server.prepared_server_output().is_none());
    assert_eq!(drain(&mut server, 3).bytes, [] as [u8; 0]);
    assert_eq!(
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap(),
        7
    );
}

#[test]
fn dispatch_refusal_releases_invoke_when_reply_cannot_fit_an_empty_queue() {
    struct BudgetedReply {
        reply: CountedReply,
        limit: usize,
    }
    impl crate::server::ConfirmedPduHandler for BudgetedReply {
        type Error = Infallible;
        fn handle_pdu(&mut self, _: &[u8]) -> Result<Vec<u8>, Self::Error> {
            panic!("expected the budget-aware callback")
        }
        fn handle_pdu_with_response_limit(
            &mut self,
            request: &[u8],
            maximum_response_bytes: usize,
        ) -> Result<Vec<u8>, Self::Error> {
            self.limit = maximum_response_bytes;
            self.reply.handle_pdu(request)
        }
    }
    let mut config = crate::stack::MmsStackConfig::default();
    config.framing.maximum_packet_len = 256;
    config.framing.maximum_pending_transmit = 256;
    let (mut client, mut server) = pair_with_config(4096, 4096, config);
    let budget = server.server_framed_transmit_pdu_limit();
    let request = read_request(7);
    let mut handler = BudgetedReply {
        reply: CountedReply {
            bytes: read_response(7, 256),
            calls: 0,
        },
        limit: 0,
    };
    assert!(matches!(
        server.dispatch_confirmed_pdu::<Infallible, _>(&request, &mut handler),
        Err(MmsDispatchError::Runner(MmsRunnerError::PduLimit(limit))) if limit == budget
    ));
    assert_eq!((handler.reply.calls, handler.limit), (1, budget));
    assert!(server.prepared_server_output().is_none());
    assert_eq!(drain(&mut server, 3).bytes, [] as [u8; 0]);
    handler.reply.bytes = read_response(7, 1);
    server
        .dispatch_confirmed_pdu::<Infallible, _>(&request, &mut handler)
        .unwrap();
    assert_eq!((handler.reply.calls, handler.limit), (2, budget));
    assert_eq!(
        consume(&mut client, &mut drain(&mut server, 3), 1),
        Some(MmsEvent::Data(handler.reply.bytes))
    );
}

#[test]
fn retained_dispatch_retries_original_positive_negative_and_reject_without_handler_replay() {
    use crate::error_pdu::*;
    let mut negative = Vec::new();
    encode_confirmed_error(
        ConfirmedErrorPdu {
            invoke_id: 7,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class: 11,
                    value: 5,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        &mut negative,
    )
    .unwrap();
    let mut reject = Vec::new();
    encode_reject(
        RejectPdu {
            original_invoke_id: Some(7),
            reason: RejectReason {
                pdu_type: 1,
                value: 1,
            },
        },
        &mut reject,
    )
    .unwrap();
    for bytes in [read_response(7, 1), negative, reject] {
        let (mut client, mut server) = pair(64, 512, 1024);
        let request = read_request(7);
        send(&mut client, &mut server, &request);
        while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
        let mut handler = CountedReply {
            bytes: bytes.clone(),
            calls: 0,
        };
        assert!(matches!(
            server.dispatch_confirmed_pdu::<Infallible, _>(&request, &mut handler),
            Err(MmsDispatchError::Runner(MmsRunnerError::Acse(_)))
        ));
        assert_eq!(
            server.prepared_server_output_kind(),
            Some(PreparedServerOutputKind::Response)
        );
        for _ in 0..3 {
            assert_eq!(server.prepared_server_output(), Some(bytes.as_slice()));
            assert!(server.retry_prepared_server_output::<Infallible>().is_err());
            assert!(
                server
                    .dispatch_confirmed_pdu::<Infallible, _>(&request, &mut handler)
                    .is_err()
            );
            assert!(server.queue_data::<Infallible>(&[0xa1, 0]).is_err());
            assert_eq!(server.process_next::<Infallible>(1).unwrap(), None);
        }
        assert_eq!(handler.calls, 1);
        let _filler = drain(&mut server, 3);
        server.retry_prepared_server_output::<Infallible>().unwrap();
        assert_eq!(server.prepared_server_output(), None);
        let mut wire = drain(&mut server, 3);
        assert_eq!(
            consume(&mut client, &mut wire, 1),
            Some(MmsEvent::Data(bytes))
        );
        assert_eq!(drain(&mut server, 3).bytes, [] as [u8; 0]);
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
        assert_eq!(handler.calls, 1);
    }
}

#[test]
fn retained_reverse_request_validation_and_discard_preserve_outgoing_quota() {
    let (_, mut server) = pair(64, 512, 1024);
    assert!(
        server
            .queue_server_request_retained::<Infallible>(&[0; 65])
            .is_err()
    );
    assert_eq!(server.prepared_server_output(), None);
    while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    let request = read_request(9);
    let original = request.clone();
    let address = original.as_ptr();
    assert!(matches!(
        server.queue_server_request_retained_owned::<Infallible>(original),
        Err(MmsRunnerError::Acse(_))
    ));
    assert_eq!(server.prepared_server_output().unwrap().as_ptr(), address);
    assert_eq!(
        server.prepared_server_output_kind(),
        Some(PreparedServerOutputKind::Request)
    );
    assert!(server.retry_prepared_server_output::<Infallible>().is_err());
    assert!(server.discard_prepared_server_output());
    assert!(!server.discard_prepared_server_output());
    let _filler = drain(&mut server, 3);
    assert_eq!(
        server
            .queue_server_request_retained::<Infallible>(&request)
            .unwrap(),
        9
    );
    assert!(
        server
            .queue_server_request_retained::<Infallible>(&read_request(10))
            .is_err()
    );
    assert_eq!(server.prepared_server_output(), None);
    let _request = drain(&mut server, 3);
    assert_eq!(
        server
            .complete_server_request::<Infallible>(&read_response(9, 1))
            .unwrap(),
        9
    );
    assert_eq!(
        server
            .queue_server_request_retained::<Infallible>(&read_request(10))
            .unwrap(),
        10
    );
}

#[test]
fn retained_final_and_cancel_output_retire_incoming_only_on_admission_or_discard() {
    for kind in 0..3 {
        let (mut client, mut server) = pair(64, 512, 1024);
        let request = read_request(7);
        send(&mut client, &mut server, &request);
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
        while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
        let result = match kind {
            0 => {
                let reply = read_response(7, 1);
                let address = reply.as_ptr();
                let result = server.complete_deferred_response_retained_owned::<Infallible>(reply);
                assert_eq!(server.prepared_server_output().unwrap().as_ptr(), address);
                result
            }
            _ => server.respond_deferred_cancel_retained::<Infallible>(7, kind == 1),
        };
        assert!(matches!(result, Err(MmsRunnerError::Acse(_))));
        let original = server.prepared_server_output().unwrap().to_vec();
        assert!(
            server
                .begin_deferred_request::<Infallible>(&request)
                .is_err()
        );
        assert!(server.retry_prepared_server_output::<Infallible>().is_err());
        assert_eq!(server.prepared_server_output(), Some(original.as_slice()));
        let _filler = drain(&mut server, 3);
        server.retry_prepared_server_output::<Infallible>().unwrap();
        let mut wire = drain(&mut server, 3);
        assert_eq!(
            consume(&mut client, &mut wire, 1),
            Some(MmsEvent::Data(original))
        );
        if kind == 2 {
            assert!(
                server
                    .begin_deferred_request::<Infallible>(&request)
                    .is_err()
            );
            server
                .complete_deferred_response_retained::<Infallible>(&read_response(7, 1))
                .unwrap();
            let _reply = drain(&mut server, 3);
        }
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
        while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
        assert!(
            server
                .complete_deferred_response_retained::<Infallible>(&read_response(7, 1))
                .is_err()
        );
        assert!(server.discard_prepared_server_output());
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
    }
}

#[test]
fn lower_reply_and_cancel_queue_refusal_keep_original_incoming_slot_until_exact_retry() {
    for cancellation in [false, true] {
        let (mut client, mut server) = pair(64, 512, 1024);
        let request = read_request(7);
        send(&mut client, &mut server, &request);
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
        while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
        let response = read_response(7, 1);
        let rejected = if cancellation {
            server.respond_deferred_cancel::<Infallible>(7, true)
        } else {
            server.complete_deferred_response::<Infallible>(&response)
        };
        assert!(matches!(rejected, Err(MmsRunnerError::Acse(_))));
        for id in [7, 8] {
            assert!(
                server
                    .begin_deferred_request::<Infallible>(&read_request(id))
                    .is_err()
            );
        }
        assert!(matches!(
            server.complete_deferred_response::<Infallible>(&read_response(99, 1)),
            Err(MmsRunnerError::Server(_))
        ));
        let _discarded = drain(&mut server, 3);
        if cancellation {
            server
                .respond_deferred_cancel::<Infallible>(7, true)
                .unwrap();
        } else {
            server
                .complete_deferred_response::<Infallible>(&response)
                .unwrap();
        }
        let mut wire = drain(&mut server, 3);
        let Some(MmsEvent::Data(bytes)) = consume(&mut client, &mut wire, 1) else {
            panic!("exact retry");
        };
        if cancellation {
            assert_eq!(crate::error_pdu::decode_cancel_response(&bytes).unwrap(), 7);
        } else {
            assert_eq!(bytes, response);
        }
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
    }
}

#[test]
fn hosted_client_preflights_confirmed_requests_before_encoding_or_registering() {
    use crate::variable_access::{
        DeleteNamedVariableListRequest, DeleteScope, NamedVariableListWithAccess, ObjectName,
        VariableAccess, VariableSpecification,
    };
    use openiec61850_alloc_profile::fail_after;

    let (mut client, mut server) = pair(512, 128, 512);
    let identifier = &[b'x'; 160];
    let name = ObjectName::VmdSpecific(identifier);
    let limits = VariableAccessLimits::default();
    let read = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariables(vec![name]),
    };
    let write = WriteRequest {
        variables: VariableAccess::ListOfVariables(vec![name]),
        values: vec![Data::Boolean(true)],
    };
    let define = NamedVariableListWithAccess {
        name: ObjectName::VmdSpecific(b"events"),
        variables: vec![VariableSpecification {
            name,
            alternate_access: None,
        }],
    };
    let delete = DeleteNamedVariableListRequest {
        scope: DeleteScope::Specific,
        names: vec![name],
        domain: None,
    };
    let service = ConfirmedService {
        tag_number: 4,
        constructed: true,
        contents: identifier,
    };
    let failures = fail_after(0, || {
        [
            client.queue_confirmed_request::<Infallible>(7, 50, service),
            client.queue_logical_devices::<Infallible>(7, 50, Some(identifier)),
            client.queue_read::<Infallible>(7, 50, &read, limits),
            client.queue_write::<Infallible>(7, 50, &write, limits),
            client.queue_variable_attributes::<Infallible>(7, 50, name, TypeLimits::default()),
            client.queue_define_data_set::<Infallible>(7, 50, &define),
            client.queue_data_set_attributes::<Infallible>(7, 50, name),
            client.queue_delete_data_sets::<Infallible>(7, 50, &delete),
            client.queue_data::<Infallible>(&[0; 129]),
        ]
    });
    assert_eq!(failures, [const { Err(MmsRunnerError::PduLimit(128)) }; 9]);
    assert_eq!(drain(&mut client, 2).bytes.len(), 0);
    let fitting = ConfirmedService {
        contents: &identifier[..121],
        ..service
    };
    client
        .queue_confirmed_request::<Infallible>(7, 50, fitting)
        .unwrap();
    let Some(MmsEvent::Data(bytes)) = consume(&mut server, &mut drain(&mut client, 2), 1) else {
        panic!("exact-fit request");
    };
    assert_eq!(bytes.len(), 128);
    let decoded = crate::confirmed::decode_confirmed_request(&bytes).unwrap();
    assert_eq!(decoded.invoke_id, 7);
    assert_eq!(decoded.service, fitting);
}

#[test]
fn conclude_refusal_checks_peer_budget_before_allocating() {
    let (client, server) = pair(64, 512, 512);
    check_conclude_refusal_budget(client, server, &[b'x'; 80], 64);
}

#[test]
fn conclude_refusal_checks_framed_queue_budget_before_allocating() {
    let mut config = crate::stack::MmsStackConfig::default();
    config.framing.maximum_packet_len = 256;
    config.framing.maximum_pending_transmit = 256;
    let (client, server) = pair_with_config(4096, 4096, config);
    let limit = server.server_framed_transmit_pdu_limit();
    assert!((128..256).contains(&limit));
    check_conclude_refusal_budget(client, server, &[b'x'; 256], limit);
}

fn check_conclude_refusal_budget(
    mut client: MmsRunner,
    mut server: MmsRunner,
    description: &[u8],
    expected_limit: usize,
) {
    use crate::error_pdu::{ErrorClass, ErrorPduError, ServiceError};
    use openiec61850_alloc_profile::fail_after;

    client.queue_conclude::<Infallible>().unwrap();
    assert_eq!(
        consume(&mut server, &mut drain(&mut client, 2), 1),
        Some(MmsEvent::ConcludeRequested)
    );
    let error = ServiceError {
        error_class: ErrorClass { class: 9, value: 1 },
        additional_code: None,
        additional_description: Some(description),
        service_specific_information: None,
    };
    assert!(matches!(
        fail_after(0, || server.reject_conclude::<Infallible>(error)),
        Err(MmsRunnerError::Negative(
            ErrorPduError::ResourceLimitExceeded { limit, .. }
        )) if limit == expected_limit
    ));
    assert_eq!(drain(&mut server, 3).bytes.len(), 0);
    server
        .reject_conclude::<Infallible>(ServiceError {
            additional_description: None,
            ..error
        })
        .unwrap();
    assert!(matches!(
        consume(&mut client, &mut drain(&mut server, 3), 1),
        Some(MmsEvent::ConcludeRefused(_))
    ));
    assert!(client.is_associated() && server.is_associated());
}

fn pair(peer: u32, local: usize, outer: usize) -> (MmsRunner, MmsRunner) {
    pair_with_config(
        peer,
        local,
        crate::stack::MmsStackConfig {
            mms: MmsLimits {
                max_pdu_size: outer,
                ..MmsLimits::default()
            },
            ..crate::stack::MmsStackConfig::default()
        },
    )
}

fn pair_with_config(
    peer: u32,
    local: usize,
    config: crate::stack::MmsStackConfig,
) -> (MmsRunner, MmsRunner) {
    let mut client = crate::stack::MmsStackConfig {
        framing: config.framing,
        session: config.session,
        ..crate::stack::MmsStackConfig::default()
    }
    .unsecured_initiator::<Infallible>(
        1,
        InitiateRequest {
            local_detail_calling: Some(peer),
            proposed_max_outstanding_calling: 1,
            proposed_max_outstanding_called: 1,
            proposed_nesting_level: Some(8),
            proposed_version: 1,
            proposed_parameter_cbb: BITS,
            services_supported_calling: BITS,
        },
        100,
    )
    .unwrap();
    let mut server = config
        .responder::<Infallible>(
            2,
            ServerPolicy {
                max_confirmed_pdu_size: local,
                local_detail_called: Some(u32::try_from(local).unwrap()),
                max_outstanding_calling: 1,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: BITS,
                services_supported: BITS,
            },
        )
        .unwrap();
    client.begin::<Infallible>(None, None, Some(8)).unwrap();
    let mut wire = drain(&mut client, 2);
    assert_eq!(consume(&mut server, &mut wire, 1), None);
    let mut wire = drain(&mut server, 3);
    assert_eq!(consume(&mut client, &mut wire, 1), None);
    let mut wire = drain(&mut client, 2);
    assert!(matches!(
        consume(&mut server, &mut wire, 1),
        Some(MmsEvent::AssociationRequested { .. })
    ));
    let application_context = oid(&[1, 0, 9506, 2, 3]);
    let results = [1, 3].map(|_| ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1])),
        provider_reason: None,
    });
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
        .unwrap();
    let mut wire = drain(&mut server, 3);
    assert!(matches!(
        consume(&mut client, &mut wire, 1),
        Some(MmsEvent::Associated(_))
    ));
    (client, server)
}

#[test]
fn framed_budget_matches_queue_admission_at_the_byte_boundary() {
    for give_tokens_prefix in [true, false] {
        let mut config = crate::stack::MmsStackConfig::default();
        config.framing.maximum_packet_len = 1024;
        config.framing.maximum_pending_transmit = 1024;
        config.session.give_tokens_prefix = give_tokens_prefix;
        if !give_tokens_prefix {
            config.session.maximum_segment_payload = 200;
        }
        let (mut client, mut server) = pair_with_config(4096, 4096, config);
        // A BER OCTET STRING provides one complete value of either exact size.
        let packet = |length| {
            let mut value = vec![0x04, 0x82];
            value.extend_from_slice(&u16::try_from(length - 4).unwrap().to_be_bytes());
            value.resize(length, 0x55);
            value
        };
        check_framed_boundary(
            &mut server,
            &mut client,
            MmsRunner::server_framed_transmit_pdu_limit,
            packet,
        );
        check_framed_boundary(
            &mut client,
            &mut server,
            MmsRunner::client_framed_transmit_pdu_limit,
            packet,
        );
    }
}

#[test]
fn framed_request_refusal_preserves_client_invoke_id() {
    use openiec61850_alloc_profile::fail_after;
    let mut config = crate::stack::MmsStackConfig::default();
    config.framing.maximum_packet_len = 1024;
    config.framing.maximum_pending_transmit = 1024;
    let (mut client, mut server) = pair_with_config(4096, 4096, config);
    let maximum = client.client_framed_transmit_pdu_limit();
    let service = ConfirmedService {
        tag_number: 4,
        constructed: true,
        contents: &[0; 1024],
    };
    assert_eq!(
        fail_after(0, || client
            .queue_confirmed_request::<Infallible>(7, 50, service)),
        Err(MmsRunnerError::PduLimit(maximum))
    );
    assert_eq!(drain(&mut client, 2).bytes, [] as [u8; 0]);
    client.queue_identify::<Infallible>(7, 50).unwrap();
    let Some(MmsEvent::Data(bytes)) = consume(&mut server, &mut drain(&mut client, 2), 1) else {
        panic!("expected Identify on the original association");
    };
    assert_eq!(
        crate::confirmed::decode_identify_request(&bytes).unwrap(),
        7
    );
}

fn check_framed_boundary(
    sender: &mut MmsRunner,
    receiver: &mut MmsRunner,
    limit: fn(&MmsRunner) -> usize,
    packet: impl Fn(usize) -> Vec<u8>,
) {
    let budget = limit(sender);
    assert!((256..1024).contains(&budget));
    assert!(
        sender
            .queue_data::<Infallible>(&packet(budget + 1))
            .is_err()
    );
    assert_eq!(drain(sender, 2).bytes, [] as [u8; 0]);
    let exact = packet(budget);
    sender.queue_data::<Infallible>(&exact).unwrap();
    assert_eq!(limit(sender), budget);
    let mut wire = drain(sender, 3);
    assert!(wire.bytes.len() > exact.len());
    assert_eq!(consume(receiver, &mut wire, 1), Some(MmsEvent::Data(exact)));
}
fn read_request(id: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    file::encode_file_read_request(id, 3, &mut bytes);
    bytes
}
fn read_response(id: u32, size: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    file::encode_file_read_response(
        id,
        FileReadResponse {
            data: &vec![0x55; size],
            more_follows: false,
        },
        &mut bytes,
    );
    bytes
}

fn send(sender: &mut MmsRunner, receiver: &mut MmsRunner, bytes: &[u8]) {
    sender.queue_data::<Infallible>(bytes).unwrap();
    let mut wire = drain(sender, 2);
    assert_eq!(
        consume(receiver, &mut wire, 1),
        Some(MmsEvent::Data(bytes.to_vec()))
    );
}
#[test]
fn deferred_reply_size_rejection_keeps_original_slot_and_queues_no_bytes() {
    for (peer, local, outer) in [(64, 512, 1024), (1024, 64, 512), (1024, 512, 64)] {
        let (mut client, mut server) = pair(peer, local, outer);
        assert_eq!(server.server_transmit_pdu_limit(), 64);
        let request = read_request(7);
        send(&mut client, &mut server, &request);
        assert_eq!(
            server
                .begin_deferred_request::<Infallible>(&request)
                .unwrap(),
            7
        );
        let response = read_response(7, 80);
        assert!(matches!(
            server.complete_deferred_response::<Infallible>(&response),
            Err(MmsRunnerError::PduLimit(64))
        ));
        assert_eq!(
            server.complete_deferred_response_retained_owned::<Infallible>(response),
            Err(MmsRunnerError::PduLimit(64))
        );
        assert!(server.prepared_server_output().is_none());
        assert_eq!(drain(&mut server, 2).bytes, [] as [u8; 0]);
        assert!(
            server
                .begin_deferred_request::<Infallible>(&read_request(8))
                .is_err()
        );
        let response = read_response(7, 1);
        server
            .complete_deferred_response::<Infallible>(&response)
            .unwrap();
        let mut wire = drain(&mut server, 3);
        assert_eq!(
            consume(&mut client, &mut wire, 1),
            Some(MmsEvent::Data(response))
        );
        assert_eq!(
            server
                .begin_deferred_request::<Infallible>(&request)
                .unwrap(),
            7
        );
        server
            .respond_deferred_cancel::<Infallible>(7, true)
            .unwrap();
    }
}
#[test]
fn deferred_reply_framed_boundary_preserves_slot_for_exact_fit() {
    let mut config = crate::stack::MmsStackConfig::default();
    config.framing.maximum_packet_len = 256;
    config.framing.maximum_pending_transmit = 256;
    let (mut client, mut server) = pair_with_config(1024, 512, config);
    let maximum = server.server_framed_transmit_pdu_limit();
    assert!(maximum < server.server_transmit_pdu_limit());
    let response = |length| {
        (0..=length)
            .map(|size| read_response(7, size))
            .find(|packet| packet.len() == length)
            .unwrap()
    };
    let request = read_request(7);
    for retained in [false, true] {
        send(&mut client, &mut server, &request);
        server
            .begin_deferred_request::<Infallible>(&request)
            .unwrap();
        let oversized = response(maximum + 1);
        let exact = response(maximum);
        if retained {
            assert_eq!(
                server.complete_deferred_response_retained::<Infallible>(&oversized),
                Err(MmsRunnerError::PduLimit(maximum))
            );
        } else {
            assert_eq!(
                server.complete_deferred_response::<Infallible>(&oversized),
                Err(MmsRunnerError::PduLimit(maximum))
            );
        }
        assert!(server.prepared_server_output().is_none());
        assert_eq!(drain(&mut server, 3).bytes, [] as [u8; 0]);
        if retained {
            server
                .complete_deferred_response_retained::<Infallible>(&exact)
                .unwrap();
        } else {
            server
                .complete_deferred_response::<Infallible>(&exact)
                .unwrap();
        }
        assert_eq!(
            consume(&mut client, &mut drain(&mut server, 3), 1),
            Some(MmsEvent::Data(exact))
        );
    }
}

#[test]
fn reverse_request_and_raw_output_use_peer_budget_but_received_reply_uses_local_budget() {
    let (mut client, mut server) = pair(64, 512, 1024);
    let mut large = Vec::new();
    file::encode_file_open_request(
        9,
        &file::FileName {
            components: vec![&[b'a'; 80]],
        },
        0,
        FileLimits::default(),
        &mut large,
    )
    .unwrap();
    assert_eq!(
        server.queue_server_request::<Infallible>(&large),
        Err(MmsRunnerError::PduLimit(64))
    );
    assert_eq!(
        server.queue_data::<Infallible>(&large),
        Err(MmsRunnerError::PduLimit(64))
    );
    assert_eq!(
        server.queue_server_request_retained_owned::<Infallible>(large),
        Err(MmsRunnerError::PduLimit(64))
    );
    assert!(server.prepared_server_output().is_none());
    assert_eq!(drain(&mut server, 2).bytes, [] as [u8; 0]);
    let request = read_request(9);
    assert_eq!(
        server.queue_server_request::<Infallible>(&request).unwrap(),
        9
    );
    let mut wire = drain(&mut server, 3);
    assert_eq!(
        consume(&mut client, &mut wire, 1),
        Some(MmsEvent::Data(request.clone()))
    );
    let response = read_response(9, 80);
    send(&mut client, &mut server, &response);
    assert_eq!(
        server
            .complete_server_request::<Infallible>(&response)
            .unwrap(),
        9
    );
    assert_eq!(
        server.queue_server_request::<Infallible>(&request).unwrap(),
        9
    );
}
#[test]
fn oversized_cancel_preserves_accepted_invocation_and_refusal_does_not_queue() {
    let (mut client, mut server) = pair(1, 512, 1024);
    let request = read_request(7);
    send(&mut client, &mut server, &request);
    server
        .begin_deferred_request::<Infallible>(&request)
        .unwrap();
    for accepted in [false, true] {
        assert_eq!(
            server.respond_deferred_cancel::<Infallible>(7, accepted),
            Err(MmsRunnerError::PduLimit(1))
        );
        assert_eq!(
            server.respond_deferred_cancel_retained::<Infallible>(7, accepted),
            Err(MmsRunnerError::PduLimit(1))
        );
        assert!(server.prepared_server_output().is_none());
        assert_eq!(drain(&mut server, 2).bytes, [] as [u8; 0]);
        assert!(
            server
                .begin_deferred_request::<Infallible>(&read_request(8))
                .is_err()
        );
        assert!(server.server_services_ready());
    }
}
#[test]
fn deferred_incoming_requests_and_reverse_responses_honor_local_capacity() {
    use crate::error_pdu::{RejectPdu, RejectReason, encode_reject};

    let (_client, mut server) = pair(1024, 64, 512);
    let mut request = Vec::new();
    file::encode_file_open_request(
        9,
        &file::FileName {
            components: vec![&[b'a'; 80]],
        },
        0,
        FileLimits::default(),
        &mut request,
    )
    .unwrap();
    assert_eq!(
        server.begin_deferred_request::<Infallible>(&request),
        Err(MmsRunnerError::PduLimit(64))
    );
    assert_eq!(
        server
            .queue_server_request::<Infallible>(&read_request(9))
            .unwrap(),
        9
    );
    assert_eq!(
        server.complete_server_request::<Infallible>(&read_response(9, 80)),
        Err(MmsRunnerError::PduLimit(64))
    );
    assert_eq!(
        server.validate_server_response::<Infallible>(&read_response(9, 80)),
        Err(MmsRunnerError::PduLimit(64))
    );
    assert!(matches!(
        server.validate_server_response::<Infallible>(&read_response(99, 1)),
        Err(MmsRunnerError::Server(_))
    ));
    for _ in 0..2 {
        assert_eq!(
            server
                .validate_server_response::<Infallible>(&read_response(9, 1))
                .unwrap(),
            9
        );
    }
    let reject = |original_invoke_id, pdu_type| {
        let mut bytes = Vec::new();
        encode_reject(
            RejectPdu {
                original_invoke_id,
                reason: RejectReason { pdu_type, value: 1 },
            },
            &mut bytes,
        )
        .unwrap();
        bytes
    };
    for bytes in [reject(None, 1), reject(Some(9), 2), reject(Some(99), 1)] {
        assert!(
            server
                .complete_server_request::<Infallible>(&bytes)
                .is_err()
        );
    }
    let valid = reject(Some(9), 1);
    assert_eq!(
        server
            .complete_server_request::<Infallible>(&valid)
            .unwrap(),
        9
    );
    assert!(
        server
            .complete_server_request::<Infallible>(&valid)
            .is_err()
    );
    assert_eq!(
        server
            .begin_deferred_request::<Infallible>(&read_request(9))
            .unwrap(),
        9
    );
}

#[test]
fn refused_cancel_preserves_slot_and_reverse_queue_failure_rolls_back_admission() {
    let (mut client, mut server) = pair(64, 512, 1024);
    let request = read_request(7);
    send(&mut client, &mut server, &request);
    server
        .begin_deferred_request::<Infallible>(&request)
        .unwrap();
    server
        .respond_deferred_cancel::<Infallible>(7, false)
        .unwrap();
    let mut wire = drain(&mut server, 3);
    let Some(MmsEvent::Data(bytes)) = consume(&mut client, &mut wire, 1) else {
        panic!("cancel refusal");
    };
    assert_eq!(
        crate::error_pdu::decode_cancel_error(&bytes)
            .unwrap()
            .invoke_id,
        7
    );
    assert!(
        server
            .begin_deferred_request::<Infallible>(&read_request(8))
            .is_err()
    );
    server
        .complete_deferred_response::<Infallible>(&read_response(7, 1))
        .unwrap();
    let _reply = drain(&mut server, 3);
    // Real lower FIFO rejection must roll back only the newly reserved outgoing slot.
    while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    assert!(matches!(
        server.queue_server_request::<Infallible>(&read_request(9)),
        Err(MmsRunnerError::Acse(_))
    ));
    let _discarded = drain(&mut server, 3);
    assert_eq!(
        server
            .queue_server_request::<Infallible>(&read_request(9))
            .unwrap(),
        9
    );
}
