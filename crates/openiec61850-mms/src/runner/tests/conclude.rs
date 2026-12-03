use super::*;

pub(super) fn cycle(client: &mut MmsRunner, server: &mut MmsRunner) {
    refusal_cycle(client, server);
    assert!(server.respond_conclude::<Infallible>().is_err());
    assert!(client.accept_conclude::<Infallible>(&[0x8b, 0]).is_err());
    for malformed in [&[0x8b][..], &[0x8b, 1, 0], &[0xab, 0], &[0x8b, 0, 0]] {
        assert_eq!(
            server.accept_conclude::<Infallible>(malformed),
            Err(MmsRunnerError::InvalidConcludePdu)
        );
        assert!(server.is_associated());
    }
    // Queue admission failure preserves the usable client and never sends a
    // Conclude behind outstanding typed or generic confirmed operations.
    client.queue_identify::<Infallible>(115, 80).unwrap();
    assert!(client.queue_conclude::<Infallible>().is_err());
    client.cancel_operation::<Infallible>(115).unwrap();
    let _discarded = drain(client, 1);
    client
        .queue_confirmed_request::<Infallible>(
            116,
            80,
            ConfirmedService {
                tag_number: 2,
                constructed: false,
                contents: &[],
            },
        )
        .unwrap();
    assert!(client.queue_conclude::<Infallible>().is_err());
    client.cancel_operation::<Infallible>(116).unwrap();
    let _discarded = drain(client, 1);
    let original_limit = client.maximum_mms_pdu_len;
    client.maximum_mms_pdu_len = 1;
    assert!(client.queue_conclude::<Infallible>().is_err());
    assert!(client.is_associated());
    client.maximum_mms_pdu_len = original_limit;
    while client.acse.queue_data::<Infallible>(&[0xa0, 0]).is_ok() {}
    assert!(client.queue_conclude::<Infallible>().is_err());
    assert!(client.is_associated());
    let _discarded = drain(client, 1);
    client.queue_conclude::<Infallible>().unwrap();
    assert!(client.queue_conclude::<Infallible>().is_err());
    assert!(client.queue_identify::<Infallible>(90, 80).is_err());
    assert!(client.begin_release::<Infallible>(None).is_err());
    let mut wire = drain(client, 1);
    assert_eq!(
        consume(server, &mut wire, 22),
        Some(MmsEvent::ConcludeRequested)
    );
    assert!(server.accept_conclude::<Infallible>(&[0x8b, 0]).is_err());
    assert!(server.queue_data::<Infallible>(&[0xa1, 0]).is_err());
    let mut called = false;
    let mut handler = |_service: ConfirmedService<'_>| {
        called = true;
        Ok::<_, Infallible>(ServerServiceResponse {
            tag_number: 2,
            constructed: false,
            contents: Vec::new(),
        })
    };
    assert!(
        server
            .dispatch_confirmed::<Infallible, _>(&[0xa0, 5, 2, 1, 1, 0x82, 0], &mut handler)
            .is_err()
    );
    assert!(!called);

    let limit = server.maximum_mms_pdu_len;
    server.maximum_mms_pdu_len = 1;
    assert_eq!(
        server.respond_conclude::<Infallible>(),
        Err(MmsRunnerError::PduLimit(1))
    );
    assert!(server.conclude_pending == super::super::conclude::ConcludeState::ServerRequested);
    server.maximum_mms_pdu_len = limit;

    // Fill the lower FIFO without changing MMS state to force real queue rejection.
    while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    assert!(server.respond_conclude::<Infallible>().is_err());
    assert!(server.conclude_pending == super::super::conclude::ConcludeState::ServerRequested);
    let _discarded = drain(server, 1);
    server.respond_conclude::<Infallible>().unwrap();
    assert!(server.conclude_pending == super::super::conclude::ConcludeState::Idle);
    assert!(!server.is_associated());
    assert!(server.respond_conclude::<Infallible>().is_err());
    assert!(server.queue_data::<Infallible>(&[0xa1, 0]).is_err());
    let mut wire = drain(server, 1);
    assert_eq!(consume(client, &mut wire, 22), Some(MmsEvent::Concluded));
    // Parent scenario then proves FINISH/DISCONNECT and cleared MMS state.
}

fn refusal_cycle(client: &mut MmsRunner, server: &mut MmsRunner) {
    use crate::error_pdu::{ErrorClass, ServiceError};
    let error = ServiceError {
        error_class: ErrorClass { class: 9, value: 1 },
        additional_code: None,
        additional_description: None,
        service_specific_information: None,
    };
    assert!(server.reject_conclude::<Infallible>(error).is_err());
    client.queue_conclude::<Infallible>().unwrap();
    let mut wire = drain(client, 1);
    assert_eq!(
        consume(server, &mut wire, 22),
        Some(MmsEvent::ConcludeRequested)
    );
    assert!(
        server
            .reject_conclude::<Infallible>(ServiceError {
                additional_description: Some(b"\n"),
                ..error
            })
            .is_err()
    );
    let limit = server.maximum_mms_pdu_len;
    server.maximum_mms_pdu_len = 1;
    assert!(server.reject_conclude::<Infallible>(error).is_err());
    server.maximum_mms_pdu_len = limit;
    while server.acse.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    assert!(server.reject_conclude::<Infallible>(error).is_err());
    assert!(!server.is_associated());
    let _discarded = drain(server, 1);
    server.reject_conclude::<Infallible>(error).unwrap();
    let mut wire = drain(server, 1);
    assert!(
        matches!(consume(client, &mut wire, 22), Some(MmsEvent::ConcludeRefused(value)) if value.error_class == error.error_class)
    );
    assert!(client.is_associated() && server.is_associated());
    assert!(server.reject_conclude::<Infallible>(error).is_err());
    // The original negotiated request capacity remains present after refusal.
    client.queue_identify::<Infallible>(120, 80).unwrap();
    client.cancel_operation::<Infallible>(120).unwrap();
    let _discarded = drain(client, 1);
}
