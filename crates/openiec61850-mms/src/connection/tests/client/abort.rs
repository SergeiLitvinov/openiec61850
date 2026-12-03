//! Abort output, immediate disconnect and abandoned-operation regressions.
use super::*;
use openiec61850_acse::AbortSource;
use openiec61850_platform::OperationStop;

#[test]
fn stopped_close_and_abort_preserve_the_association_before_submission() {
    use crate::ied::{IedClient, blocking::IedError};
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    let (client, _server, stats) = pair();
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let writes = stats.writes.get();
    let mut wake = TestIedWake::default();
    let token = CancellationToken::default();
    token.cancel();
    for (operation, expected) in [
        (
            OperationContext::new(0, &Clock, &NeverCancel),
            OperationStop::DeadlineElapsed,
        ),
        (
            OperationContext::new(100, &Clock, &token),
            OperationStop::Cancelled,
        ),
    ] {
        let stopped = |result| {
            assert!(
                matches!(result, Err(IedError::Client(MmsClientError::Stopped(stop))) if stop == expected)
            );
        };
        stopped(client.blocking().close(operation));
        stopped(client.blocking().abort(operation));
        let mut adapter = client.asynchronous(&mut wake);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(result) = std::pin::pin!(adapter.close(operation)).poll(&mut cx) else {
            panic!("stopped close must complete on the first poll");
        };
        stopped(result);
        let Poll::Ready(result) = std::pin::pin!(adapter.abort(operation)).poll(&mut cx) else {
            panic!("stopped Abort must complete on the first poll");
        };
        stopped(result);
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(stats.drops.get(), 0);
    assert_eq!((wake.arms, wake.disarms), (0, 0));
}

#[test]
fn async_abort_drains_fragmented_output_and_disarms() {
    use crate::ied::IedClient;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let (client, mut server, stats) = pair();
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let mut peer_aborted = false;
    let mut completed = false;
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut abort = std::pin::pin!(adapter.abort(context()));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..10000 {
            if !completed && let Poll::Ready(result) = abort.as_mut().poll(&mut cx) {
                result.unwrap();
                completed = true;
            }
            if let MmsPumpStatus::Event(MmsEvent::Aborted {
                source: AbortSource::User,
                diagnostic: None,
            }) = server.pump(context(), 1).unwrap()
            {
                peer_aborted = true;
                server.shutdown_write().unwrap();
            }
            if completed && peer_aborted {
                break;
            }
        }
    }
    assert!(completed && peer_aborted);
    assert_eq!(client.state(), MmsClientState::Aborted);
    assert!(wake.arms > 1);
    assert_eq!(wake.disarms, 1);
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn abort_drains_fragmented_output_without_dispatching_late_input_and_is_terminal() {
    let (mut client, mut server, stats) = pair();
    // Peer data already in flight must not re-enter the aborted client decoder.
    server
        .runner_mut()
        .acse_mut()
        .queue_data::<std::io::Error>(&[0xa3, 0xff])
        .unwrap();

    client.abort(80).unwrap();
    assert_eq!(client.state(), MmsClientState::Aborting);
    assert!(matches!(
        client.identify(80),
        Err(MmsClientError::NotReady(MmsClientState::Aborting))
    ));
    let mut aborted = false;
    let mut observed = false;
    for _ in 0..10000 {
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Aborted => aborted = true,
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            other => panic!("unexpected abort: {other:?}"),
        }
        match server.pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::Aborted {
                source: AbortSource::User,
                diagnostic: None,
            }) => {
                observed = true;
                server.shutdown_write().unwrap();
            }
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock | MmsPumpStatus::EndOfStream => {}
            other @ MmsPumpStatus::Event(_) => panic!("unexpected peer: {other:?}"),
        }
        if aborted && observed {
            break;
        }
    }
    assert!(aborted && observed);

    assert_eq!(stats.drops.get(), 1);
    assert!(stats.writes.get() > 1);
    let writes = stats.writes.get();
    assert!(matches!(
        client.poll(context(), 1000).unwrap(),
        MmsClientEvent::Aborted
    ));
    assert_eq!(client.disconnect(), None);
    assert_eq!(client.state(), MmsClientState::Aborted);
    assert_eq!(stats.writes.get(), writes);
}

#[test]
fn abort_timeout_cancellation_and_shutdown_error_drop_transport_without_retry() {
    for failure in 0..3 {
        let (mut client, _server, stats) = pair();
        client.abort(20).unwrap();
        let cancel = CancellationToken::default();
        if failure == 1 {
            cancel.cancel();
        }
        if failure == 2 {
            stats.fail_shutdown.set(true);
        }
        let mut error = None;
        for _ in 0..1000 {
            match client.poll(
                OperationContext::new(100, &Clock, &cancel),
                if failure == 0 { 20 } else { 1 },
            ) {
                Err(value) => {
                    error = Some(value);
                    break;
                }
                Ok(MmsClientEvent::Progress | MmsClientEvent::WouldBlock) => {}
                other => panic!("unexpected failed abort: {other:?}"),
            }
        }
        assert!(matches!(
            (failure, error),
            (
                0,
                Some(MmsClientError::Stopped(OperationStop::DeadlineElapsed))
            ) | (1, Some(MmsClientError::Stopped(OperationStop::Cancelled)))
                | (
                    2,
                    Some(MmsClientError::Connection(MmsConnectionError::Shutdown(_)))
                )
        ));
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
fn busy_abort_preserves_request_but_disconnect_abandons_it_without_further_io() {
    for delivered in [false, true] {
        let (mut client, mut server, stats) = pair();
        let id = client
            .write(
                &WriteRequest {
                    variables: variables(),
                    values: vec![Data::Boolean(true)],
                },
                VariableAccessLimits::default(),
                80,
            )
            .unwrap();
        if delivered {
            request(&mut client, &mut server);
        }
        assert!(matches!(client.abort(80), Err(MmsClientError::Busy)));
        assert_eq!(client.state(), MmsClientState::Busy);
        let writes = stats.writes.get();
        assert_eq!(client.disconnect(), Some(id));
        assert_eq!(client.state(), MmsClientState::Disconnected);
        assert_eq!(stats.drops.get(), 1);
        assert!(matches!(
            client.poll(context(), 1000).unwrap(),
            MmsClientEvent::Disconnected
        ));
        assert_eq!(client.disconnect(), None);
        assert_eq!(stats.writes.get(), writes);
        assert!(matches!(
            client.identify(80),
            Err(MmsClientError::NotReady(MmsClientState::Disconnected))
        ));
    }
}

#[test]
fn disconnect_owns_establishment_release_and_abort_cleanup() {
    let (connection, _server, stats) = unassociated(false);
    let (stream, runner) = connection.into_parts();
    let connecting =
        MmsClientConnect::new(stream, runner, ClientConnectOptions::default(), 80).unwrap();
    let mut client = MmsClient::new(connecting);
    assert!(matches!(
        client.abort(80),
        Err(MmsClientError::NotReady(MmsClientState::Connecting))
    ));
    assert_eq!(client.disconnect(), None);
    assert_eq!(stats.writes.get(), 0);
    assert_eq!(stats.drops.get(), 1);
    for abort in [false, true] {
        let (mut client, _server, stats) = pair();
        if abort {
            client.abort(80).unwrap();
        } else {
            client.close(80).unwrap();
        }
        let writes = stats.writes.get();
        assert_eq!(client.disconnect(), None);
        assert_eq!(stats.drops.get(), 1);
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(client.state(), MmsClientState::Disconnected);
    }
}

#[test]
fn abort_waits_for_transport_close_records_and_cannot_extend_its_deadline() {
    let (mut client, _server, stats) = pair();
    stats.pending_shutdown.set(true);
    client.abort(20).unwrap();
    for _ in 0..1000 {
        assert!(matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock
        ));
    }
    assert_eq!(stats.drops.get(), 0);
    assert!(matches!(
        client.abort(100),
        Err(MmsClientError::NotReady(MmsClientState::Aborting))
    ));
    assert!(matches!(
        client.poll(context(), 20),
        Err(MmsClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    assert_eq!(stats.drops.get(), 1);
}
