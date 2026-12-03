//! Request-validation rejection must not expose malformed typed input to applications.
use core::cell::Cell;
use openiec61850_mms::{confirmed::*, error_pdu::*, server::*};
fn request(id: u32, service: u32, contents: &[u8], output: &mut [u8]) -> usize {
    encode_confirmed_request_into(
        ConfirmedPdu {
            invoke_id: id,
            service: ConfirmedService {
                tag_number: service,
                constructed: service != 2,
                contents,
            },
        },
        output,
    )
    .unwrap()
}
#[test]
fn complete_invalid_services_reject_only_after_every_declared_reply_fits() {
    let reasons = [
        RejectReason {
            pdu_type: 1,
            value: 4,
        },
        RejectReason {
            pdu_type: 1,
            value: i64::MAX,
        },
    ];
    for id in [127, 128, u32::MAX] {
        for service in [2, 4, 99] {
            let mut input = [0; 64];
            let length = request(id, service, &[0xff], &mut input);
            let mut expected = [0; 64];
            let required = encode_reject_into(
                RejectPdu {
                    original_invoke_id: Some(id),
                    reason: reasons[1],
                },
                &mut expected,
            )
            .unwrap();
            for capacity in 0..=required {
                let handlers = Cell::new(0);
                let maps = Cell::new(0);
                let mut handler =
                    |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
                        handlers.set(handlers.get() + 1);
                        Err(9)
                    };
                let mut policy = |envelope: ConfirmedPdu<'_>, _: &ServerServiceError| {
                    assert_eq!(envelope.invoke_id, id);
                    assert_eq!(envelope.service.contents, &[0xff]);
                    maps.set(maps.get() + 1);
                    Some(0)
                };
                let mut adapter =
                    CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default())
                        .with_request_rejects(&mut policy, &reasons)
                        .unwrap();
                let mut output = [0x55; 64];
                let result = adapter.handle_pdu(&input[..length], &mut output[..capacity]);
                assert_eq!(handlers.get(), 0);
                if capacity < required {
                    assert!(matches!(
                        result,
                        Err(CallerMmsRequestRejectError::Negative(_))
                    ));
                    assert_eq!(maps.get(), 0);
                    assert_eq!(output, [0x55; 64]);
                } else {
                    let used = result.unwrap();
                    assert_eq!(
                        decode_reject(&output[..used]).unwrap(),
                        RejectPdu {
                            original_invoke_id: Some(id),
                            reason: reasons[0]
                        }
                    );
                    assert_eq!(maps.get(), 1);
                    assert!(output[used..].iter().all(|byte| *byte == 0x55));
                }
            }
        }
    }
}
#[test]
fn invalid_envelopes_limits_and_mapping_refusal_preserve_output() {
    let reasons = [RejectReason {
        pdu_type: 1,
        value: 4,
    }];
    let handlers = Cell::new(0);
    let maps = Cell::new(0);
    let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
        handlers.set(handlers.get() + 1);
        Err(9)
    };
    let mut policy = |_: ConfirmedPdu<'_>, _: &ServerServiceError| {
        maps.set(maps.get() + 1);
        Some(0)
    };
    let mut input = [0; 64];
    let length = request(128, 4, &[0xff], &mut input);
    for cut in 0..length {
        let mut adapter =
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default())
                .with_request_rejects(&mut policy, &reasons)
                .unwrap();
        let mut output = [0x55; 64];
        assert!(matches!(
            adapter.handle_pdu(&input[..cut], &mut output),
            Err(CallerMmsRequestRejectError::Typed(
                TypedMmsHandlerError::Validation(_)
            ))
        ));
        assert_eq!(output, [0x55; 64]);
    }
    for limits in [
        ServerServiceLimits {
            max_pdu_size: length - 1,
            ..Default::default()
        },
        ServerServiceLimits {
            confirmed: ConfirmedDecodeLimits {
                max_service_size: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        let mut adapter = CallerMmsServiceAdapter::new(&mut handler, limits)
            .with_request_rejects(&mut policy, &reasons)
            .unwrap();
        let mut output = [0x55; 64];
        assert!(adapter.handle_pdu(&input[..length], &mut output).is_err());
        assert_eq!(output, [0x55; 64]);
    }
    assert_eq!((handlers.get(), maps.get()), (0, 0));
    for selected in [None, Some(1)] {
        let mut policy = |_: ConfirmedPdu<'_>, _: &ServerServiceError| selected;
        let mut adapter =
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default())
                .with_request_rejects(&mut policy, &reasons)
                .unwrap();
        let mut output = [0x55; 64];
        let result = adapter.handle_pdu(&input[..length], &mut output);
        if selected.is_none() {
            assert!(matches!(result, Err(CallerMmsRequestRejectError::Typed(_))));
        } else {
            assert!(matches!(
                result,
                Err(CallerMmsRequestRejectError::Mapping {
                    index: 1,
                    reasons: 1,
                    ..
                })
            ));
        }
        assert_eq!(output, [0x55; 64]);
    }
    for invalid in [
        &[][..],
        &[RejectReason {
            pdu_type: 2,
            value: 0,
        }][..],
    ] {
        assert!(
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default())
                .with_request_rejects(&mut policy, invalid)
                .is_err()
        );
    }
}
#[test]
fn valid_requests_keep_original_handler_and_response_validation_without_rejection_policy() {
    for failure in [false, true] {
        let maps = Cell::new(0);
        let mut policy = |_: ConfirmedPdu<'_>, _: &ServerServiceError| {
            maps.set(maps.get() + 1);
            Some(0)
        };
        let mut handler =
            |request: BorrowedServerRequest<'_>, output: &mut [u8]| -> Result<usize, u8> {
                if failure {
                    return Err(9);
                }
                encode_identify_response_into(
                    request.invoke_id,
                    IdentifyResponse {
                        vendor_name: b"v",
                        model_name: b"m",
                        revision: b"r",
                    },
                    output,
                )
                .map_err(|_| 8)
            };
        let reasons = [RejectReason {
            pdu_type: 1,
            value: 4,
        }];
        let mut adapter =
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default())
                .with_request_rejects(&mut policy, &reasons)
                .unwrap();
        let mut input = [0; 64];
        let length = encode_identify_request_into(128, &mut input).unwrap();
        let mut output = [0; 64];
        let result = adapter.handle_pdu(&input[..length], &mut output);
        if failure {
            assert_eq!(
                result,
                Err(CallerMmsRequestRejectError::Typed(
                    TypedMmsHandlerError::Handler(9)
                ))
            );
        } else {
            assert_eq!(
                decode_identify_response(&output[..result.unwrap()])
                    .unwrap()
                    .0,
                128
            );
        }
        assert_eq!(maps.get(), 0);
    }
}
