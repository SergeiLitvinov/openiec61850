//! No-allocator complete-envelope preflight and explicit finite error mapping.
use core::cell::Cell;
use openiec61850_mms::{confirmed::*, error_pdu::*, server::*};
#[test]
fn every_declared_negative_fits_before_handler_or_mapper_runs() {
    let classes = [
        ErrorClass { class: 7, value: 3 },
        ErrorClass {
            class: 3,
            value: i64::MAX,
        },
    ];
    for id in [127, 128, u32::MAX] {
        let mut input = [0; 64];
        let size = encode_identify_request_into(id, &mut input).unwrap();
        let mut expected = [0; 128];
        let required = encode_confirmed_error_into(
            ConfirmedErrorPdu {
                invoke_id: id,
                modifier_position: None,
                service_error: ServiceError {
                    error_class: classes[1],
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            ErrorPduLimits::default(),
            &mut expected,
        )
        .unwrap();
        for capacity in 0..=required + 1 {
            let calls = Cell::new(0);
            let maps = Cell::new(0);
            let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
                calls.set(calls.get() + 1);
                Err(9)
            };
            let mut policy = |request: BorrowedServerRequest<'_>, error: &u8| {
                assert_eq!(request.invoke_id, id);
                assert_eq!(*error, 9);
                maps.set(maps.get() + 1);
                Some(0)
            };
            let mut responder = CallerMmsErrorResponder::new(
                &mut handler,
                &mut policy,
                &classes,
                ServerServiceLimits {
                    max_pdu_size: 128,
                    ..ServerServiceLimits::default()
                },
            )
            .unwrap();
            let mut adapter = responder.adapter();
            let mut output = [0x55; 128];
            let result = adapter.handle_pdu(&input[..size], &mut output[..capacity]);
            if capacity < required {
                assert!(result.is_err());
                assert_eq!(calls.get(), 0);
                assert_eq!(maps.get(), 0);
                assert_eq!(output, [0x55; 128]);
            } else {
                let length = result.unwrap();
                let error = decode_confirmed_error(&output[..length]).unwrap();
                assert_eq!(error.invoke_id, id);
                assert_eq!(error.service_error.error_class, classes[0]);
                assert_eq!(error.service_error.additional_description, None);
                assert_eq!(calls.get(), 1);
                assert_eq!(maps.get(), 1);
                assert!(output[length..].iter().all(|byte| *byte == 0x55));
            }
        }
        let calls = Cell::new(0);
        let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
            calls.set(calls.get() + 1);
            Err(9)
        };
        let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| Some(0);
        let mut responder = CallerMmsErrorResponder::new(
            &mut handler,
            &mut policy,
            &classes,
            ServerServiceLimits {
                max_pdu_size: required - 1,
                ..ServerServiceLimits::default()
            },
        )
        .unwrap();
        assert!(
            responder
                .adapter()
                .handle_pdu(&input[..size], &mut [0; 128])
                .is_err()
        );
        assert_eq!(calls.get(), 0);
    }
}
#[test]
fn invalid_unmapped_and_out_of_profile_errors_stay_local() {
    let calls = Cell::new(0);
    let maps = Cell::new(0);
    let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
        calls.set(calls.get() + 1);
        Err(9)
    };
    for classes in [
        &[][..],
        &[ErrorClass {
            class: 13,
            value: 0,
        }][..],
    ] {
        let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| Some(0);
        assert!(
            CallerMmsErrorResponder::new(
                &mut handler,
                &mut policy,
                classes,
                ServerServiceLimits::default()
            )
            .is_err()
        );
        assert_eq!(calls.get(), 0);
    }
    let classes = [ErrorClass { class: 7, value: 3 }];
    for selected in [None, Some(1)] {
        let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| {
            maps.set(maps.get() + 1);
            selected
        };
        let mut responder = CallerMmsErrorResponder::new(
            &mut handler,
            &mut policy,
            &classes,
            ServerServiceLimits::default(),
        )
        .unwrap();
        let mut output = [0x55; 64];
        let result = responder.handle_service(
            BorrowedServerRequest {
                invoke_id: 1,
                value: openiec61850_mms::runner::BorrowedMmsRequest::Identify,
            },
            &mut output,
        );
        if selected.is_none() {
            assert_eq!(result, Err(CallerMmsErrorResponseError::Service(9)));
        } else {
            assert_eq!(
                result,
                Err(CallerMmsErrorResponseError::Mapping {
                    error: 9,
                    index: 1,
                    classes: 1
                })
            );
        }
        assert_eq!(output, [0x55; 64]);
    }
    assert_eq!(calls.get(), 2);
    assert_eq!(maps.get(), 2);
    let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| Some(0);
    let mut responder = CallerMmsErrorResponder::new(
        &mut handler,
        &mut policy,
        &classes,
        ServerServiceLimits::default(),
    )
    .unwrap();
    assert!(
        responder
            .adapter()
            .handle_pdu(&[0xa0, 0], &mut [0; 64])
            .is_err()
    );
    assert_eq!(calls.get(), 2);
}

#[test]
fn mixed_negative_profile_preflights_every_reply_and_preserves_exact_correlation() {
    let reason = RejectReason {
        pdu_type: 1,
        value: i64::MAX,
    };
    let replies = [
        CallerMmsNegativeReply::Confirmed(ErrorClass { class: 7, value: 3 }),
        CallerMmsNegativeReply::Reject(reason),
    ];
    for id in [127, 128, u32::MAX] {
        let mut input = [0; 64];
        let input_length = encode_identify_request_into(id, &mut input).unwrap();
        let mut expected = [0; 64];
        let required = encode_reject_into(
            RejectPdu {
                original_invoke_id: Some(id),
                reason,
            },
            &mut expected,
        )
        .unwrap();
        for selected in [0, 1] {
            for capacity in 0..=required {
                let calls = Cell::new(0);
                let maps = Cell::new(0);
                let mut handler =
                    |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
                        calls.set(calls.get() + 1);
                        Err(9)
                    };
                let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| {
                    maps.set(maps.get() + 1);
                    Some(selected)
                };
                let mut responder = CallerMmsErrorResponder::new_replies(
                    &mut handler,
                    &mut policy,
                    &replies,
                    ServerServiceLimits::default(),
                )
                .unwrap();
                let mut output = [0x55; 64];
                let result = responder
                    .adapter()
                    .handle_pdu(&input[..input_length], &mut output[..capacity]);
                if capacity < required {
                    assert!(result.is_err());
                    assert_eq!((calls.get(), maps.get()), (0, 0));
                    assert_eq!(output, [0x55; 64]);
                } else {
                    let length = result.unwrap();
                    assert_eq!((calls.get(), maps.get()), (1, 1));
                    if selected == 1 {
                        assert_eq!(&output[..length], &expected[..required]);
                        assert_eq!(
                            decode_reject(&output[..length]).unwrap(),
                            RejectPdu {
                                original_invoke_id: Some(id),
                                reason
                            }
                        );
                    } else {
                        assert_eq!(
                            decode_confirmed_error(&output[..length]).unwrap().invoke_id,
                            id
                        );
                    }
                    assert!(output[length..].iter().all(|byte| *byte == 0x55));
                }
            }
        }
    }
}

#[test]
fn reject_profile_validates_reasons_limits_and_unmapped_failures_before_publication() {
    let calls = Cell::new(0);
    let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, u8> {
        calls.set(calls.get() + 1);
        Err(9)
    };
    let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| Some(0);
    for replies in [
        &[][..],
        &[CallerMmsNegativeReply::Reject(RejectReason {
            pdu_type: 0,
            value: 1,
        })][..],
        &[CallerMmsNegativeReply::Reject(RejectReason {
            pdu_type: 2,
            value: 1,
        })][..],
        &[CallerMmsNegativeReply::Reject(RejectReason {
            pdu_type: 12,
            value: 1,
        })][..],
    ] {
        assert!(
            CallerMmsErrorResponder::new_replies(
                &mut handler,
                &mut policy,
                replies,
                ServerServiceLimits::default()
            )
            .is_err()
        );
    }
    assert_eq!(calls.get(), 0);
    let replies = [CallerMmsNegativeReply::Reject(RejectReason {
        pdu_type: 1,
        value: 1,
    })];
    let request = BorrowedServerRequest {
        invoke_id: u32::MAX,
        value: openiec61850_mms::runner::BorrowedMmsRequest::Identify,
    };
    for limits in [
        ServerServiceLimits {
            max_pdu_size: 1,
            ..Default::default()
        },
        ServerServiceLimits {
            negative: ErrorPduLimits {
                max_pdu_size: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        let mut responder =
            CallerMmsErrorResponder::new_replies(&mut handler, &mut policy, &replies, limits)
                .unwrap();
        let mut output = [0x55; 64];
        assert!(responder.handle_service(request, &mut output).is_err());
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0x55; 64]);
    }
    for selected in [None, Some(1)] {
        let mut policy = |_: BorrowedServerRequest<'_>, _: &u8| selected;
        let mut responder = CallerMmsErrorResponder::new_replies(
            &mut handler,
            &mut policy,
            &replies,
            ServerServiceLimits::default(),
        )
        .unwrap();
        let mut output = [0x55; 64];
        let result = responder.handle_service(request, &mut output);
        if selected.is_none() {
            assert_eq!(result, Err(CallerMmsErrorResponseError::Service(9)));
        } else {
            assert_eq!(
                result,
                Err(CallerMmsErrorResponseError::Mapping {
                    error: 9,
                    index: 1,
                    classes: 1
                })
            );
        }
        assert_eq!(output, [0x55; 64]);
    }
}
