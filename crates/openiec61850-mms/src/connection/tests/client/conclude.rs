//! Client Conclude and complete close regressions through fragmented OSI layers.
use super::*;
use openiec61850_platform::OperationStop;

pub(super) fn await_conclude(client: &mut MmsClient<Pipe>, server: &mut MmsConnection<Pipe>) {
    for _ in 0..10000 {
        assert!(matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock
        ));
        match server.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => return,
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
            other => panic!("unexpected Conclude request: {other:?}"),
        }
    }
    panic!("Conclude was not received");
}

#[test]
fn conclude_release_eof_blocks_services_and_drops_once() {
    let (mut client, mut server, stats) = pair();
    client.conclude_and_close(80).unwrap();
    assert_eq!(client.state(), MmsClientState::Closing);
    assert!(client.identify(70).is_err());
    assert!(client.close(80).is_err());
    assert!(client.conclude_and_close(90).is_err());
    await_conclude(&mut client, &mut server);
    server
        .runner_mut()
        .respond_conclude::<std::io::Error>()
        .unwrap();
    let mut released = false;
    let mut closed = false;
    for _ in 0..10000 {
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Closed => {
                closed = true;
                break;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            other => panic!("unexpected close: {other:?}"),
        }
        match server.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }) => {
                assert!(!released);
                server
                    .runner_mut()
                    .respond_release::<std::io::Error>(None)
                    .unwrap();
                released = true;
            }
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock | MmsPumpStatus::EndOfStream => {}
            other @ MmsPumpStatus::Event(_) => panic!("unexpected server close: {other:?}"),
        }
        if released {
            server.shutdown_write().unwrap();
        }
    }
    assert!(released && closed);
    assert_eq!(client.state(), MmsClientState::Closed);
    assert_eq!(stats.drops.get(), 1);
    let writes = stats.writes.get();
    assert!(matches!(
        client.poll(context(), 1000).unwrap(),
        MmsClientEvent::Closed
    ));
    assert_eq!(writes, stats.writes.get());
}

#[test]
fn busy_conclude_preserves_pending_request_and_invoke_id() {
    let (mut client, _server, stats) = pair();
    let id = client.identify(70).unwrap();
    let writes = stats.writes.get();
    assert!(matches!(
        client.conclude_and_close(80),
        Err(MmsClientError::Busy)
    ));
    assert_eq!(client.state(), MmsClientState::Busy);
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(client.disconnect(), Some(id));
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn malformed_negative_and_colliding_conclude_never_fall_back_to_release() {
    for response in [
        &[0x8c][..],
        &[0x8c, 1, 0],
        &[0xac, 0],
        &[0x8c, 0, 0],
        &[0xad, 0],
        &[0x8d, 5, 0xa0, 3, 0x89, 1, 1],
        &[0xad, 5, 0xa0, 3, 0x89, 1, 2],
        &[0x8b, 0],
        &[0xa3, 0],
        &[0x8c, 0, 0x8c, 0],
    ] {
        let (mut client, mut server, stats) = pair();
        client.conclude_and_close(80).unwrap();
        await_conclude(&mut client, &mut server);
        server
            .runner_mut()
            .acse_mut()
            .queue_data::<std::io::Error>(response)
            .unwrap();
        let mut failed = false;
        for _ in 0..10000 {
            if client.poll(context(), 1).is_err() {
                failed = true;
                break;
            }
            assert!(!matches!(
                server.pump(context(), 1).unwrap(),
                MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
            ));
        }
        assert!(failed, "accepted {response:?}");
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
        let writes = stats.writes.get();
        assert!(matches!(
            client.poll(context(), 1),
            Err(MmsClientError::AlreadyFailed)
        ));
        assert_eq!(stats.writes.get(), writes);
    }
}

#[test]
fn conclude_deadline_cancellation_and_eof_are_terminal() {
    for mode in 0..4 {
        let (mut client, mut server, stats) = pair();
        client.conclude_and_close(20).unwrap();
        if mode != 0 {
            await_conclude(&mut client, &mut server);
        }
        let cancelled = CancellationToken::default();
        let result = match mode {
            0 | 1 => client.poll(context(), 20),
            2 => {
                cancelled.cancel();
                client.poll(OperationContext::new(100, &Clock, &cancelled), 1)
            }
            _ => {
                drop(server);
                client.poll(context(), 1)
            }
        };
        assert!(result.is_err());
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
        assert!(client.conclude_and_close(1000).is_err());
    }
}

#[test]
fn conclude_does_not_reset_deadline_before_acse_release() {
    let (mut client, mut server, stats) = pair();
    client.conclude_and_close(20).unwrap();
    await_conclude(&mut client, &mut server);
    server
        .runner_mut()
        .respond_conclude::<std::io::Error>()
        .unwrap();
    let mut release = false;
    for _ in 0..10000 {
        client.poll(context(), 19).unwrap();
        if matches!(
            server.pump(context(), 19).unwrap(),
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
        ) {
            release = true;
            break;
        }
    }
    assert!(release);
    assert!(matches!(
        client.poll(context(), 20),
        Err(MmsClientError::Close(ClientCloseError::Stopped(
            OperationStop::DeadlineElapsed
        )))
    ));
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn release_refusal_after_conclude_cannot_recover_ready_state() {
    let (mut client, mut server, stats) = pair();
    client.conclude_and_close(80).unwrap();
    await_conclude(&mut client, &mut server);
    server
        .runner_mut()
        .respond_conclude::<std::io::Error>()
        .unwrap();
    let mut refused = false;
    let mut failed = false;
    for _ in 0..10000 {
        match client.poll(context(), 1) {
            Err(_) => {
                failed = true;
                break;
            }
            Ok(MmsClientEvent::Progress | MmsClientEvent::WouldBlock) => {}
            other => panic!("unexpected release outcome: {other:?}"),
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
        ) {
            server
                .runner_mut()
                .respond_release::<std::io::Error>(Some(ReleaseResponseReason::NotFinished))
                .unwrap();
            refused = true;
        }
    }
    assert!(refused && failed);
    assert_eq!(client.state(), MmsClientState::Failed);
    assert!(client.identify(90).is_err());
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn refused_conclude_restores_connection_and_monotonic_invoke_ids_without_replay() {
    use crate::error_pdu::{ErrorClass, ServiceError};
    let (mut client, mut server, stats) = pair();
    for expected_id in [1, 2] {
        let id = client
            .read(&read(), VariableAccessLimits::default(), 70)
            .unwrap();
        assert_eq!(id, expected_id);
        let _wire = request(&mut client, &mut server);
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&read_response(
                id,
                vec![AccessResult::Success(Data::Boolean(true))],
            ))
            .unwrap();
        assert!(
            matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Read { invoke_id, .. } if invoke_id == id)
        );
        client.conclude_and_close(80).unwrap();
        await_conclude(&mut client, &mut server);
        server
            .runner_mut()
            .reject_conclude::<std::io::Error>(ServiceError {
                error_class: ErrorClass { class: 9, value: 1 },
                additional_code: Some(42),
                additional_description: Some(b"continue"),
                service_specific_information: None,
            })
            .unwrap();
        let MmsClientEvent::ConcludeRefused(error) = next(&mut client, &mut server).unwrap() else {
            panic!("missing refusal")
        };
        assert_eq!(error.error_class, ErrorClass { class: 9, value: 1 });
        assert_eq!(
            error.additional_description.as_deref(),
            Some(&b"continue"[..])
        );
        assert_eq!(error.additional_code, Some(42));
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
    }
    // A caller can explicitly choose direct release after a refusal.
    close(&mut client, &mut server, false);
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn duplicate_or_unsolicited_conclude_refusal_cannot_complete_a_confirmed_request() {
    let wire = [0xad, 5, 0xa0, 3, 0x89, 1, 1];
    for duplicate in [false, true] {
        let (mut client, mut server, stats) = pair();
        if duplicate {
            client.conclude_and_close(80).unwrap();
            await_conclude(&mut client, &mut server);
            // Use the server API to restore its service state as well.
            server
                .runner_mut()
                .reject_conclude::<std::io::Error>(crate::error_pdu::ServiceError {
                    error_class: crate::error_pdu::ErrorClass { class: 9, value: 1 },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                })
                .unwrap();
            assert!(matches!(
                next(&mut client, &mut server).unwrap(),
                MmsClientEvent::ConcludeRefused(_)
            ));
        }
        client.identify(70).unwrap();
        let _request = request(&mut client, &mut server);
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&wire)
            .unwrap();
        assert!(next(&mut client, &mut server).is_err());
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
    }
}
