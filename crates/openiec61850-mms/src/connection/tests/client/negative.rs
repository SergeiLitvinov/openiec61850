use super::*;
use crate::error_pdu::{
    ConfirmedErrorPdu, ErrorClass, RejectPdu, RejectReason, ServiceError, encode_confirmed_error,
    encode_reject,
};
use crate::runner::NegativeResponse;

fn service_error(id: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_confirmed_error(
        ConfirmedErrorPdu {
            invoke_id: id,
            modifier_position: Some(2),
            service_error: ServiceError {
                error_class: ErrorClass { class: 7, value: 2 },
                additional_code: Some(19),
                additional_description: Some(b"denied"),
                service_specific_information: None,
            },
        },
        &mut bytes,
    )
    .unwrap();
    bytes
}
#[test]
fn negative_requests_complete_and_connection_is_reusable() {
    let (mut client, mut server, stats) = pair();
    let mut held = Vec::new();
    for rejected in [false, true] {
        let id = client.identify(70).unwrap();
        request(&mut client, &mut server);
        let mut bytes = service_error(id);
        if rejected {
            bytes.clear();
            encode_reject(
                RejectPdu {
                    original_invoke_id: Some(id),
                    reason: RejectReason {
                        pdu_type: 1,
                        value: 1,
                    },
                },
                &mut bytes,
            )
            .unwrap();
        }
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&bytes)
            .unwrap();
        let MmsClientEvent::Negative { invoke_id, result } =
            next(&mut client, &mut server).unwrap()
        else {
            panic!("negative")
        };
        assert_eq!(invoke_id, id);
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
        held.push(result);
    }
    assert!(
        matches!(&held[0], NegativeResponse::Service { additional_description: Some(description), additional_code: Some(19), .. } if description == b"denied")
    );
    assert!(matches!(
        held[1],
        NegativeResponse::Rejected(RejectReason {
            pdu_type: 1,
            value: 1
        })
    ));
    client
        .read(&read(), VariableAccessLimits::default(), 70)
        .unwrap();
    request(&mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&read_response(
            3,
            vec![AccessResult::Success(Data::Boolean(true))],
        ))
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::Read { invoke_id: 3, .. }
    ));
    close(&mut client, &mut server, false);
}
#[test]
fn unrelated_malformed_late_and_duplicate_negatives_fail_closed() {
    for mode in 0..7 {
        let (mut client, mut server, stats) = pair();
        client.identify(70).unwrap();
        request(&mut client, &mut server);
        let mut bytes = service_error(if mode == 0 { 77 } else { 1 });
        if matches!(mode, 1 | 2 | 6) {
            bytes.clear();
            encode_reject(
                RejectPdu {
                    original_invoke_id: if mode == 1 { None } else { Some(1) },
                    reason: RejectReason {
                        pdu_type: match mode {
                            2 => 2,
                            6 => 5, // PDU error, even with the live request's invoke ID.
                            _ => 1,
                        },
                        value: 1,
                    },
                },
                &mut bytes,
            )
            .unwrap();
        }
        if mode == 3 {
            bytes.push(0);
        }
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&bytes)
            .unwrap();
        if mode == 4 {
            assert!(matches!(
                next(&mut client, &mut server).unwrap(),
                MmsClientEvent::Negative { .. }
            ));
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&bytes)
                .unwrap();
        }
        let outcome = if mode == 5 {
            client.poll(context(), 70)
        } else {
            next(&mut client, &mut server)
        };
        assert!(outcome.is_err(), "mode {mode}");
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
    }
}
