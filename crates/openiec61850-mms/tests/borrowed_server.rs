//! Core server negotiation, atomic caller storage, full-PDU dispatch and owned parity.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::confirmed::*;
use openiec61850_mms::error_pdu::*;
use openiec61850_mms::server::*;
use openiec61850_mms::*;
fn policy() -> ServerPolicy<'static> {
    ServerPolicy {
        max_confirmed_pdu_size: 128,
        local_detail_called: Some(4096),
        max_outstanding_calling: 2,
        max_outstanding_called: 3,
        max_nesting_level: Some(4),
        version: 1,
        parameter_cbb: BitString {
            unused_bits: 4,
            bytes: &[0xcc, 0xf0],
        },
        services_supported: BitString {
            unused_bits: 0,
            bytes: &[0xa0],
        },
    }
}
fn request() -> InitiateRequest<'static> {
    InitiateRequest {
        local_detail_calling: Some(8192),
        proposed_max_outstanding_calling: 3,
        proposed_max_outstanding_called: 4,
        proposed_nesting_level: Some(8),
        proposed_version: 1,
        proposed_parameter_cbb: BitString {
            unused_bits: 2,
            bytes: &[0xf0, 0x7c],
        },
        services_supported_calling: BitString {
            unused_bits: 0,
            bytes: &[0xff],
        },
    }
}
fn encode_request(value: InitiateRequest<'_>) -> Vec<u8> {
    let mut output = vec![0; 1024];
    let n = encode_initiate_request_into(value, &mut output).unwrap();
    output.truncate(n);
    output
}
#[test]
fn negotiation_independent_input_tracking_close_and_reclamation() {
    let mut bytes = [0xa5; 8];
    let mut incoming = [ConfirmedSlot::EMPTY; 4];
    let mut outgoing = [ConfirmedSlot::EMPTY; 4];
    let ptrs = (bytes.as_ptr(), incoming.as_ptr(), outgoing.as_ptr());
    let mut server = BorrowedServerAssociation::new(
        policy(),
        BorrowedServerBuffers {
            parameter_cbb: &mut bytes,
            incoming: &mut incoming,
            outgoing: &mut outgoing,
        },
    );
    assert_eq!(server.state(), ServerState::Idle);
    assert!(server.negotiated().is_none());
    assert!(matches!(
        server.register_incoming(1),
        Err(ServerError::InvalidState { .. })
    ));
    let mut wire = encode_request(request());
    let mut output = [0xa5; 128];
    let n = server.accept_initiate(&wire, &mut output).unwrap();
    wire.fill(0);
    let negotiated = server.negotiated().unwrap();
    assert_eq!(negotiated.local_detail_calling, Some(8192));
    assert_eq!(negotiated.max_outstanding_calling, 2);
    assert_eq!(negotiated.max_outstanding_called, 3);
    assert_eq!(negotiated.nesting_level, Some(4));
    assert_eq!(
        negotiated.parameter_cbb,
        BitString {
            unused_bits: 4,
            bytes: &[0xc0, 0x70]
        }
    );
    let response = decode_initiate_response(&output[..n]).unwrap();
    assert_eq!(response.negotiated_parameter_cbb, negotiated.parameter_cbb);
    assert_eq!(
        response.services_supported_called,
        policy().services_supported
    );
    assert!(output[n..].iter().all(|b| *b == 0xa5));
    let before = output;
    assert!(
        server
            .accept_initiate(&encode_request(request()), &mut output)
            .is_err()
    );
    assert_eq!(output, before);
    server.register_incoming(0).unwrap();
    server.register_incoming(u32::MAX).unwrap();
    assert_eq!(
        server.register_incoming(0),
        Err(ServerError::Confirmed(ConfirmedError::DuplicateInvokeId(0)))
    );
    assert_eq!(
        server.register_incoming(1),
        Err(ServerError::Confirmed(ConfirmedError::OutstandingLimit(2)))
    );
    for id in [0, 1, u32::MAX] {
        server.register_outgoing(id).unwrap();
    }
    assert_eq!(
        server.register_outgoing(2),
        Err(ServerError::Confirmed(ConfirmedError::OutstandingLimit(3)))
    );
    assert_eq!(server.incoming_pending_count(), 2);
    assert_eq!(server.outgoing_pending_count(), 3);
    server.complete_incoming(0).unwrap();
    server.complete_outgoing(0).unwrap();
    server.close();
    assert!(server.negotiated().is_none());
    assert_eq!(server.incoming_pending_count(), 0);
    assert_eq!(server.outgoing_pending_count(), 0);
    server
        .accept_initiate(&encode_request(request()), &mut output)
        .unwrap();
    server.register_incoming(0).unwrap();
    let buffers = server.into_buffers();
    assert_eq!(
        (
            buffers.parameter_cbb.as_ptr(),
            buffers.incoming.as_ptr(),
            buffers.outgoing.as_ptr()
        ),
        ptrs
    );
    assert_eq!(&buffers.parameter_cbb[2..], &[0xa5; 6]);
    assert_eq!(&buffers.incoming[2..], &[ConfirmedSlot::EMPTY; 2]);
    assert_eq!(buffers.outgoing[3], ConfirmedSlot::EMPTY);
}
#[test]
fn every_short_output_and_storage_region_preflight_are_atomic() {
    let wire = encode_request(request());
    let required = {
        let mut bytes = [0; 2];
        let mut incoming = [ConfirmedSlot::EMPTY; 2];
        let mut outgoing = [ConfirmedSlot::EMPTY; 3];
        let mut server = BorrowedServerAssociation::new(
            policy(),
            BorrowedServerBuffers {
                parameter_cbb: &mut bytes,
                incoming: &mut incoming,
                outgoing: &mut outgoing,
            },
        );
        server.accept_initiate(&wire, &mut [0; 128]).unwrap()
    };
    for capacity in 0..required {
        let mut bytes = [0xa5; 4];
        let mut incoming = [ConfirmedSlot::EMPTY; 4];
        let mut outgoing = [ConfirmedSlot::EMPTY; 4];
        let mut output = [0xa5; 128];
        let mut server = BorrowedServerAssociation::new(
            policy(),
            BorrowedServerBuffers {
                parameter_cbb: &mut bytes,
                incoming: &mut incoming,
                outgoing: &mut outgoing,
            },
        );
        assert_eq!(
            server.accept_initiate(&wire, &mut output[..capacity]),
            Err(ServerError::Mms(MmsError::BerSlice(
                SliceEncodeError::BufferTooSmall { required }
            )))
        );
        assert_eq!(server.state(), ServerState::Idle);
        assert!(server.negotiated().is_none());
        let buffers = server.into_buffers();
        assert_eq!(buffers.parameter_cbb, [0xa5; 4]);
        assert_eq!(buffers.incoming, [ConfirmedSlot::EMPTY; 4]);
        assert_eq!(buffers.outgoing, [ConfirmedSlot::EMPTY; 4]);
        assert_eq!(output, [0xa5; 128]);
    }
    for short in 0..3 {
        let mut bytes = [0xa5; 4];
        let mut incoming = [ConfirmedSlot::EMPTY; 4];
        let mut outgoing = [ConfirmedSlot::EMPTY; 4];
        let mut output = [0xa5; 128];
        let mut server = BorrowedServerAssociation::new(
            policy(),
            BorrowedServerBuffers {
                parameter_cbb: &mut bytes[..if short == 0 { 1 } else { 4 }],
                incoming: &mut incoming[..if short == 1 { 1 } else { 4 }],
                outgoing: &mut outgoing[..if short == 2 { 2 } else { 4 }],
            },
        );
        let expected = match short {
            0 => ServerError::StorageTooSmall {
                resource: "parameter CBB",
                required: 2,
            },
            1 => ServerError::Confirmed(ConfirmedError::StorageTooSmall { required: 2 }),
            _ => ServerError::Confirmed(ConfirmedError::StorageTooSmall { required: 3 }),
        };
        assert_eq!(server.accept_initiate(&wire, &mut output), Err(expected));
        assert_eq!(server.state(), ServerState::Idle);
        let _ = server.into_buffers();
        assert_eq!(bytes, [0xa5; 4]);
        assert_eq!(incoming, [ConfirmedSlot::EMPTY; 4]);
        assert_eq!(outgoing, [ConfirmedSlot::EMPTY; 4]);
        assert_eq!(output, [0xa5; 128]);
    }
}
#[test]
fn policy_rejection_and_incoming_decode_quotas_preserve_storage() {
    for case in 0..6 {
        let mut policy = policy();
        let mut req = request();
        let mut limits = DecodeLimits::default();
        match case {
            0 => req.proposed_version = 2,
            1 => policy.parameter_cbb.unused_bits = 8,
            2 => policy.services_supported.bytes = &[1],
            3 => req.proposed_max_outstanding_calling = 0,
            4 => limits.max_pdu_size = 0,
            _ => limits.max_capability_octets = 0,
        }
        if case == 2 {
            policy.services_supported.unused_bits = 1;
        }
        let wire = encode_request(req);
        let mut bytes = [0xa5; 4];
        let mut incoming = [ConfirmedSlot::EMPTY; 4];
        let mut outgoing = [ConfirmedSlot::EMPTY; 4];
        let mut output = [0xa5; 128];
        let mut server = BorrowedServerAssociation::with_limits(
            policy,
            BorrowedServerBuffers {
                parameter_cbb: &mut bytes,
                incoming: &mut incoming,
                outgoing: &mut outgoing,
            },
            limits,
        );
        assert!(server.accept_initiate(&wire, &mut output).is_err());
        assert_eq!(server.state(), ServerState::Idle);
        let _ = server.into_buffers();
        assert_eq!(bytes, [0xa5; 4]);
        assert_eq!(incoming, [ConfirmedSlot::EMPTY; 4]);
        assert_eq!(outgoing, [ConfirmedSlot::EMPTY; 4]);
        assert_eq!(output, [0xa5; 128]);
    }
}
#[test]
fn bit_intersections_and_nested_limit_match_independent_bit_reference() {
    for length in [0, 1, 127, 128] {
        for unused in 0..=7 {
            if length == 0 && unused != 0 {
                continue;
            }
            let mut left = vec![0xf0; length];
            if let Some(last) = left.last_mut() {
                *last &= u8::MAX << unused;
            }
            let right = [0xcc; 128];
            let mut req = request();
            req.proposed_parameter_cbb = BitString {
                unused_bits: unused,
                bytes: &left,
            };
            req.proposed_nesting_level = None;
            let mut policy = policy();
            policy.parameter_cbb = BitString {
                unused_bits: 2,
                bytes: &right,
            };
            let bits = (length * 8 - usize::from(unused)).min(right.len() * 8 - 2);
            let mut expected = vec![0; bits.div_ceil(8)];
            for bit in 0..bits {
                if left[bit / 8] & (0x80 >> (bit % 8)) != 0
                    && right[bit / 8] & (0x80 >> (bit % 8)) != 0
                {
                    expected[bit / 8] |= 0x80 >> (bit % 8);
                }
            }
            let wire = encode_request(req);
            let mut bytes = [0xa5; 128];
            let mut incoming = [ConfirmedSlot::EMPTY; 2];
            let mut outgoing = [ConfirmedSlot::EMPTY; 3];
            let mut output = [0xa5; 512];
            let mut server = BorrowedServerAssociation::new(
                policy,
                BorrowedServerBuffers {
                    parameter_cbb: &mut bytes,
                    incoming: &mut incoming,
                    outgoing: &mut outgoing,
                },
            );
            let n = server.accept_initiate(&wire, &mut output).unwrap();
            let negotiated = server.negotiated().unwrap();
            assert_eq!(negotiated.parameter_cbb.bytes, expected);
            assert_eq!(
                usize::from(negotiated.parameter_cbb.unused_bits),
                expected.len() * 8 - bits
            );
            assert_eq!(negotiated.nesting_level, None);
            assert_eq!(
                decode_initiate_response(&output[..n])
                    .unwrap()
                    .negotiated_parameter_cbb,
                negotiated.parameter_cbb
            );
            #[cfg(feature = "alloc")]
            {
                let mut owned = ServerAssociation::new(policy);
                let mut encoded = vec![42];
                owned.accept_initiate(&wire, &mut encoded).unwrap();
                assert_eq!(&encoded[1..], &output[..n]);
                assert_eq!(owned.negotiated().unwrap().parameter_cbb, expected);
                assert_eq!(server.register_incoming(1), owned.register_incoming(1));
                assert_eq!(server.register_incoming(1), owned.register_incoming(1));
                assert_eq!(server.register_outgoing(1), owned.register_outgoing(1));
                assert_eq!(server.complete_incoming(1), owned.complete_incoming(1));
                assert_eq!(server.complete_outgoing(1), owned.complete_outgoing(1));
            }
        }
    }
}
fn confirmed_request(id: u32) -> Vec<u8> {
    let mut output = vec![0; 32];
    let n = encode_identify_request_into(id, &mut output).unwrap();
    output.truncate(n);
    output
}
#[test]
fn directional_peer_budget_caps_handler_without_reducing_receive_or_leaking_ids() {
    for peer in [None, Some(0), Some(32), Some(128), Some(u32::MAX)] {
        let mut cbb = [0; 2];
        let mut incoming = [ConfirmedSlot::EMPTY; 2];
        let mut outgoing = [ConfirmedSlot::EMPTY; 3];
        let mut server = BorrowedServerAssociation::new(
            policy(),
            BorrowedServerBuffers {
                parameter_cbb: &mut cbb,
                incoming: &mut incoming,
                outgoing: &mut outgoing,
            },
        );
        assert_eq!(
            (server.receive_pdu_limit(), server.transmit_pdu_limit()),
            (128, 128)
        );
        let mut initiation = request();
        initiation.local_detail_calling = peer;
        server
            .accept_initiate(&encode_request(initiation), &mut [0; 128])
            .unwrap();
        let maximum = peer.map_or(128, |n| (n as usize).min(128));
        assert_eq!(
            (server.receive_pdu_limit(), server.transmit_pdu_limit()),
            (128, maximum)
        );
        server.register_incoming(22).unwrap();
        server.register_outgoing(11).unwrap();
        let mut encoded = [0; 128];
        let used = encode_confirmed_request_into(
            ConfirmedPdu {
                invoke_id: 7,
                service: ConfirmedService {
                    tag_number: 2,
                    constructed: true,
                    contents: &[0; 40],
                },
            },
            &mut encoded,
        )
        .unwrap();
        assert!(used > 32); // The advertised peer budget governs output, not this incoming request.
        let mut observed = usize::MAX;
        let mut callback = |_: &[u8], scratch: &mut [u8]| -> Result<usize, &'static str> {
            observed = scratch.len();
            Err("refuse before mutation")
        };
        let mut output = [0xa5; 128];
        assert_eq!(
            server.dispatch_confirmed_pdu_into(
                &encoded[..used],
                &mut [0; 128],
                &mut output,
                &mut callback
            ),
            Err(DispatchError::Handler("refuse before mutation"))
        );
        assert_eq!(observed, maximum);
        assert_eq!(output, [0xa5; 128]);
        assert_eq!(
            (
                server.incoming_pending_count(),
                server.outgoing_pending_count()
            ),
            (1, 1)
        );
        server.register_incoming(7).unwrap();
        server.complete_incoming(7).unwrap();
        server.close();
        assert_eq!(server.transmit_pdu_limit(), 128);
    }
}
fn reply(kind: u8, id: u32) -> Vec<u8> {
    let mut output = vec![0; 64];
    let n = match kind {
        0 => encode_confirmed_response_into(
            ConfirmedPdu {
                invoke_id: id,
                service: ConfirmedService {
                    tag_number: 2,
                    constructed: true,
                    contents: &[],
                },
            },
            &mut output,
        )
        .unwrap(),
        1 => encode_confirmed_error_into(
            ConfirmedErrorPdu {
                invoke_id: id,
                modifier_position: None,
                service_error: ServiceError {
                    error_class: ErrorClass { class: 7, value: 3 },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            ErrorPduLimits::default(),
            &mut output,
        )
        .unwrap(),
        _ => encode_reject_into(
            RejectPdu {
                original_invoke_id: Some(id),
                reason: RejectReason {
                    pdu_type: 1,
                    value: 2,
                },
            },
            &mut output,
        )
        .unwrap(),
    };
    output.truncate(n);
    output
}
#[test]
fn full_pdu_dispatch_positive_negative_output_atomicity_and_cleanup() {
    let mut bytes = [0; 2];
    let mut incoming = [ConfirmedSlot::EMPTY; 2];
    let mut outgoing = [ConfirmedSlot::EMPTY; 3];
    let mut server = BorrowedServerAssociation::new(
        policy(),
        BorrowedServerBuffers {
            parameter_cbb: &mut bytes,
            incoming: &mut incoming,
            outgoing: &mut outgoing,
        },
    );
    server
        .accept_initiate(&encode_request(request()), &mut [0; 128])
        .unwrap();
    server.register_incoming(22).unwrap();
    server.register_outgoing(11).unwrap();
    let request = confirmed_request(7);
    for kind in 0..3 {
        let response = reply(kind, 7);
        let mut calls = 0;
        let mut handler = |_request: &[u8], scratch: &mut [u8]| -> Result<usize, &'static str> {
            calls += 1;
            if scratch.len() < response.len() {
                return Err("short reply storage");
            }
            scratch[..response.len()].copy_from_slice(&response);
            Ok(response.len())
        };
        let mut output = [0xa5; 128];
        let mut scratch = [0; 128];
        assert!(matches!(
            server.dispatch_confirmed_pdu_into(
                &request,
                &mut scratch,
                &mut output[..0],
                &mut handler
            ),
            Err(DispatchError::Handler("short reply storage"))
        ));
        assert_eq!(output, [0xa5; 128]);
        assert_eq!(server.incoming_pending_count(), 1);
        let n = server
            .dispatch_confirmed_pdu_into(&request, &mut scratch, &mut output, &mut handler)
            .unwrap();
        assert_eq!(&output[..n], response);
        assert!(output[n..].iter().all(|b| *b == 0xa5));
        assert_eq!(calls, 2);
        assert_eq!(server.incoming_pending_count(), 1);
        assert_eq!(server.outgoing_pending_count(), 1);
    }
    let mut output = [0xa5; 128];
    let mut scratch = [0; 128];
    let mut handler = |_request: &[u8], scratch: &mut [u8]| -> Result<usize, &'static str> {
        scratch.fill(42);
        Err("application failure")
    };
    assert_eq!(
        server.dispatch_confirmed_pdu_into(&request, &mut scratch, &mut output, &mut handler),
        Err(DispatchError::Handler("application failure"))
    );
    assert_eq!(output, [0xa5; 128]);
    assert_eq!(scratch, [42; 128]);
    assert_eq!(server.incoming_pending_count(), 1);
    server.register_incoming(7).unwrap();
    server.complete_incoming(7).unwrap();
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one association fixture verifies invalid input, reservation release and bounded reply rejection"
)]
fn invalid_requests_do_not_call_handler_and_invalid_replies_release_reservation() {
    let mut bytes = [0; 2];
    let mut incoming = [ConfirmedSlot::EMPTY; 2];
    let mut outgoing = [ConfirmedSlot::EMPTY; 3];
    let mut server = BorrowedServerAssociation::new(
        policy(),
        BorrowedServerBuffers {
            parameter_cbb: &mut bytes,
            incoming: &mut incoming,
            outgoing: &mut outgoing,
        },
    );
    let mut calls = 0;
    let mut handler = |_request: &[u8], _scratch: &mut [u8]| -> Result<usize, &'static str> {
        calls += 1;
        Ok(0)
    };
    let mut output = [0xa5; 128];
    let mut scratch = [0; 128];
    let req = confirmed_request(7);
    assert!(
        server
            .dispatch_confirmed_pdu_into(&req, &mut scratch, &mut output, &mut handler)
            .is_err()
    );
    server
        .accept_initiate(&encode_request(request()), &mut [0; 128])
        .unwrap();
    assert!(
        server
            .dispatch_confirmed_pdu_into(&[0xa0, 0], &mut scratch, &mut output, &mut handler)
            .is_err()
    );
    assert!(
        server
            .dispatch_confirmed_pdu_into(&[0; 129], &mut scratch, &mut output, &mut handler)
            .is_err()
    );
    server.register_incoming(7).unwrap();
    assert!(
        server
            .dispatch_confirmed_pdu_into(&req, &mut scratch, &mut output, &mut handler)
            .is_err()
    );
    server.register_incoming(8).unwrap();
    assert!(
        server
            .dispatch_confirmed_pdu_into(
                &confirmed_request(9),
                &mut scratch,
                &mut output,
                &mut handler
            )
            .is_err()
    );
    assert_eq!(calls, 0);
    assert_eq!(output, [0xa5; 128]);
    server.complete_incoming(7).unwrap();
    server.complete_incoming(8).unwrap();
    for response in [
        reply(0, 8),
        reply(1, 8),
        reply(2, 8),
        vec![0xa2, 0],
        vec![0xa4, 3, 0x81, 1, 2],
        vec![0x86, 1, 7],
    ] {
        let mut handler = |_request: &[u8], scratch: &mut [u8]| -> Result<usize, &'static str> {
            scratch[..response.len()].copy_from_slice(&response);
            Ok(response.len())
        };
        assert!(
            server
                .dispatch_confirmed_pdu_into(&req, &mut scratch, &mut output, &mut handler)
                .is_err()
        );
        assert_eq!(output, [0xa5; 128]);
        assert_eq!(server.incoming_pending_count(), 0);
        server.register_incoming(7).unwrap();
        server.complete_incoming(7).unwrap();
    }
    let mut handler = |_request: &[u8], scratch: &mut [u8]| -> Result<usize, &'static str> {
        Ok(scratch.len() + 1)
    };
    assert_eq!(
        server.dispatch_confirmed_pdu_into(&req, &mut scratch, &mut output, &mut handler),
        Err(DispatchError::Server(ServerError::InvalidResponseLength {
            returned: 129,
            capacity: 128
        }))
    );
    assert_eq!(server.incoming_pending_count(), 0);
    assert_eq!(output, [0xa5; 128]);
    let mut large_scratch = [0; 160];
    let mut handler = |_: &[u8], _: &mut [u8]| -> Result<usize, &'static str> { Ok(129) };
    assert_eq!(
        server.dispatch_confirmed_pdu_into(&req, &mut large_scratch, &mut output, &mut handler),
        Err(DispatchError::Server(ServerError::InvalidResponseLength {
            returned: 129,
            capacity: 128
        }))
    );
    assert_eq!(server.incoming_pending_count(), 0);
    assert_eq!(output, [0xa5; 128]);
}

#[cfg(feature = "alloc")]
#[test]
fn owned_and_core_full_pdu_dispatch_have_identical_correlation_results() {
    struct Handler {
        response: Vec<u8>,
    }
    impl ConfirmedPduHandler for Handler {
        type Error = &'static str;
        fn handle_pdu(&mut self, _: &[u8]) -> Result<Vec<u8>, Self::Error> {
            Ok(self.response.clone())
        }
    }
    impl CallerConfirmedPduHandler for Handler {
        type Error = &'static str;
        fn handle_pdu(&mut self, _: &[u8], output: &mut [u8]) -> Result<usize, Self::Error> {
            output[..self.response.len()].copy_from_slice(&self.response);
            Ok(self.response.len())
        }
    }
    let mut bytes = [0; 2];
    let mut incoming = [ConfirmedSlot::EMPTY; 2];
    let mut outgoing = [ConfirmedSlot::EMPTY; 3];
    let mut core = BorrowedServerAssociation::new(
        policy(),
        BorrowedServerBuffers {
            parameter_cbb: &mut bytes,
            incoming: &mut incoming,
            outgoing: &mut outgoing,
        },
    );
    let mut owned = ServerAssociation::new(policy());
    let wire = encode_request(request());
    core.accept_initiate(&wire, &mut [0; 128]).unwrap();
    owned.accept_initiate(&wire, &mut vec![]).unwrap();
    for response in [
        reply(0, 7),
        reply(1, 7),
        reply(2, 7),
        reply(0, 8),
        reply(1, 8),
        reply(2, 8),
        vec![0xa2, 0],
        vec![0xa4, 3, 0x81, 1, 2],
    ] {
        let mut handler = Handler { response };
        let req = confirmed_request(7);
        let mut output = [0xa5; 128];
        let mut encoded = vec![42];
        let result =
            core.dispatch_confirmed_pdu_into(&req, &mut [0; 128], &mut output, &mut handler);
        let owned_result = owned.dispatch_confirmed_pdu(&req, &mut encoded, &mut handler);
        assert_eq!(result.as_ref().map(|_| ()), owned_result.as_ref().copied());
        if let Ok(n) = result {
            assert_eq!(&output[..n], &encoded[1..]);
        } else {
            assert_eq!(output, [0xa5; 128]);
            assert_eq!(encoded, [42]);
        }
        assert_eq!(core.register_incoming(7), owned.register_incoming(7));
        assert_eq!(core.complete_incoming(7), owned.complete_incoming(7));
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One negotiated association verifies input rejection, response publication and cleanup together"
)]
fn typed_service_validation_blocks_callback_and_bad_response_publication() {
    use openiec61850_mms::runner::BorrowedMmsRequest;
    use openiec61850_mms::variable_access::*;
    let mut bytes = [0; 2];
    let mut incoming = [ConfirmedSlot::EMPTY; 2];
    let mut outgoing = [ConfirmedSlot::EMPTY; 3];
    let mut server = BorrowedServerAssociation::new(
        policy(),
        BorrowedServerBuffers {
            parameter_cbb: &mut bytes,
            incoming: &mut incoming,
            outgoing: &mut outgoing,
        },
    );
    server
        .accept_initiate(&encode_request(request()), &mut [0; 128])
        .unwrap();
    let mut scratch = [0; 128];
    let mut output = [0x55; 128];
    let calls = core::cell::Cell::new(0);
    let limits = ServerServiceLimits::default();
    let mut valid = [0; 64];
    let size = encode_identify_request_into(7, &mut valid).unwrap();
    let valid = &valid[..size];
    // Valid envelope with malformed service, unsupported service or request quota: callback is never reached.
    for (wire, limits) in [
        (&b"\xa0\x08\x02\x01\x07\x82\x03bad"[..], limits),
        (&b"\xa0\x06\x02\x01\x07\x9f\x37\x00"[..], limits),
        (
            valid,
            ServerServiceLimits {
                max_pdu_size: 1,
                ..limits
            },
        ),
    ] {
        let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| {
            calls.set(calls.get() + 1);
            Ok::<_, ()>(0)
        };
        let mut adapter = CallerMmsServiceAdapter::new(&mut handler, limits);
        assert!(
            server
                .dispatch_confirmed_pdu_into(wire, &mut scratch, &mut output, &mut adapter)
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0x55; 128]);
        assert_eq!(server.incoming_pending_count(), 0);
    }
    // Scratch mutation is allowed, but invalid handler output never reaches published output.
    for bad in 0..5 {
        let mut handler = |request: BorrowedServerRequest<'_>, response: &mut [u8]| {
            assert_eq!(request.value, BorrowedMmsRequest::Identify);
            calls.set(calls.get() + 1);
            let length = match bad {
                0 => encode_identify_response_into(
                    8,
                    IdentifyResponse {
                        vendor_name: b"v",
                        model_name: b"m",
                        revision: b"r",
                    },
                    response,
                )
                .unwrap(),
                1 => openiec61850_mms::services::encode_status_response_into(
                    7,
                    openiec61850_mms::services::StatusResponse {
                        logical: openiec61850_mms::services::LogicalStatus::StateChangesAllowed,
                        physical: openiec61850_mms::services::PhysicalStatus::Operational,
                        local_detail: None,
                    },
                    response,
                )
                .unwrap(),
                2 => response.len() + 1,
                3 => {
                    response[0] = 0xa1;
                    1
                }
                _ => encode_identify_response_into(
                    7,
                    IdentifyResponse {
                        vendor_name: b"too long",
                        model_name: b"m",
                        revision: b"r",
                    },
                    response,
                )
                .unwrap(),
            };
            Ok::<_, ()>(length)
        };
        let mut adapter = CallerMmsServiceAdapter::new(
            &mut handler,
            ServerServiceLimits {
                confirmed: ConfirmedDecodeLimits {
                    max_identify_string: 1,
                    ..limits.confirmed
                },
                ..limits
            },
        );
        assert!(
            server
                .dispatch_confirmed_pdu_into(valid, &mut scratch, &mut output, &mut adapter)
                .is_err()
        );
        assert_eq!(output, [0x55; 128]);
        assert_eq!(server.incoming_pending_count(), 0);
    }
    // A named-list Read has unknown cardinality; explicit Read/Write retain request counts.
    let names = [ObjectName::VmdSpecific(b"x"), ObjectName::VmdSpecific(b"y")];
    let mut input = [0; 128];
    let length = encode_read_request_into(
        7,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
        },
        &mut input,
    )
    .unwrap();
    let bounded = ServerServiceLimits {
        services: openiec61850_mms::runner::MmsResponseLimits {
            variables: VariableAccessLimits {
                max_items: 1,
                ..limits.services.variables
            },
            ..limits.services
        },
        ..limits
    };
    assert!(decode_server_request(&input[..length], &bounded).is_err());
    let decoded = decode_server_request(&input[..length], &limits).unwrap();
    let length = encode_read_response_into(
        7,
        BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Failure(3)]),
        &mut scratch,
    )
    .unwrap();
    assert_eq!(
        validate_server_response(decoded, &scratch[..length], &limits),
        Err(ServerServiceError::ResultCount {
            expected: 2,
            actual: 1
        })
    );
    let length = encode_read_request_into(
        7,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::VariableListName(names[0]),
        },
        &mut input,
    )
    .unwrap();
    let decoded = decode_server_request(&input[..length], &limits).unwrap();
    let length = encode_read_response_into(
        7,
        BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Failure(3)]),
        &mut scratch,
    )
    .unwrap();
    validate_server_response(decoded, &scratch[..length], &limits).unwrap();
}

#[test]
fn typed_server_negative_profile_names_and_variable_quotas() {
    use openiec61850_mms::services::*;
    let limits = ServerServiceLimits::default();
    let mut input = [0; 128];
    let mut output = [0; 128];
    let length = encode_get_name_list_request_into(
        7,
        GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::DomainSpecific(b"long"),
            continue_after: Some(b"x"),
        },
        &mut input,
    )
    .unwrap();
    let bounded = ServerServiceLimits {
        services: openiec61850_mms::runner::MmsResponseLimits {
            names: NameListLimits {
                max_identifier_length: 1,
                ..limits.services.names
            },
            ..limits.services
        },
        ..limits
    };
    assert!(decode_server_request(&input[..length], &bounded).is_err());
    let decoded = decode_server_request(&input[..length], &limits).unwrap();
    for kind in [1, 2] {
        let length = encode_reject_into(
            RejectPdu {
                original_invoke_id: Some(7),
                reason: RejectReason {
                    pdu_type: kind,
                    value: 1,
                },
            },
            &mut output,
        )
        .unwrap();
        assert_eq!(
            validate_server_response(decoded, &output[..length], &limits).is_ok(),
            kind == 1
        );
    }
    let length = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 7,
            modifier_position: None,
            service_error: openiec61850_mms::error_pdu::ServiceError {
                error_class: ErrorClass { class: 4, value: 1 },
                additional_code: None,
                additional_description: Some(b"denied"),
                service_specific_information: None,
            },
        },
        limits.negative,
        &mut output,
    )
    .unwrap();
    validate_server_response(decoded, &output[..length], &limits).unwrap();
    let bounded = ServerServiceLimits {
        negative: ErrorPduLimits {
            max_description_length: 1,
            ..limits.negative
        },
        ..limits
    };
    assert!(validate_server_response(decoded, &output[..length], &bounded).is_err());
}

#[test]
fn typed_server_requires_requested_read_specification_before_publication() {
    use openiec61850_mms::{runner::BorrowedMmsRequest, variable_access::*};
    let names = [ObjectName::VmdSpecific(b"x")];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let request = BorrowedServerRequest {
        invoke_id: 7,
        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: true,
            variables,
        }),
    };
    let results = [BorrowedAccessResult::Failure(3)];
    let limits = ServerServiceLimits::default();
    let mut output = [0; 128];
    let n = encode_read_response_into(7, BorrowedAccessResults::from_slice(&results), &mut output)
        .unwrap();
    assert!(matches!(
        validate_server_response(request, &output[..n], &limits),
        Err(ServerServiceError::VariableAccess(
            VariableAccessError::MissingField("requested Read specification")
        ))
    ));
    let n = encode_read_response_with_specification_into(
        7,
        BorrowedReadResponse {
            variables: Some(variables),
            results: BorrowedAccessResults::from_slice(&results),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    validate_server_response(request, &output[..n], &limits).unwrap();
    let wrong_names = [ObjectName::AssociationSpecific(b"x")];
    let n = encode_read_response_with_specification_into(
        7,
        BorrowedReadResponse {
            variables: Some(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_names(&wrong_names),
            )),
            results: BorrowedAccessResults::from_slice(&results),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    assert_eq!(
        validate_server_response(request, &output[..n], &limits),
        Err(ServerServiceError::VariableAccess(
            VariableAccessError::ReadSpecificationMismatch
        ))
    );
}
