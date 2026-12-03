use super::close::{
    Pipe, Stats, answer_association, context, unassociated, unassociated_with_responder,
};
use super::*;
use crate::client::{MmsClient, MmsClientError, MmsClientEvent, MmsClientState};
use crate::confirmed::{IdentifyResponse, encode_identify_response};
use openiec61850_acse::ReleaseResponseReason;
use std::rc::Rc;

fn pair() -> (MmsClient<Pipe>, MmsConnection<Pipe>, Rc<Stats>) {
    pair_with_responder(responder())
}

fn pair_with_responder(
    server_runner: MmsRunner,
) -> (MmsClient<Pipe>, MmsConnection<Pipe>, Rc<Stats>) {
    let (connection, mut server, stats) = unassociated_with_responder(false, server_runner);
    let (stream, runner) = connection.into_parts();
    let connecting =
        MmsClientConnect::new(stream, runner, ClientConnectOptions::default(), 80).unwrap();
    let mut client = MmsClient::new(connecting);
    assert_eq!(client.state(), MmsClientState::Connecting);
    assert!(matches!(
        client.identify(70),
        Err(MmsClientError::NotReady(_))
    ));
    for _ in 0..10000 {
        if matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Associated
        ) {
            assert_eq!(client.state(), MmsClientState::Ready);
            assert_eq!(client.negotiated().unwrap().max_outstanding_calling, 1);
            return (client, server, stats);
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
        ) {
            answer_association(&mut server, true);
        }
    }
    panic!("connect");
}
fn variables() -> VariableAccess<'static> {
    VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(b"value")])
}
fn read() -> ReadRequest<'static> {
    ReadRequest {
        specification_with_result: false,
        variables: variables(),
    }
}
fn request(client: &mut MmsClient<Pipe>, server: &mut MmsConnection<Pipe>) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            client.poll(context(), 1).unwrap(),
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            return data;
        }
    }
    panic!("request");
}
fn next(
    client: &mut MmsClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<MmsClientEvent, MmsClientError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match client.poll(context(), 1)? {
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            result => return Ok(result),
        }
    }
    panic!("response");
}
fn read_response(id: u32, results: Vec<AccessResult<'_>>) -> Vec<u8> {
    let mut encoded = Vec::new();
    encode_read_response(id, &ReadResponse { results }, &mut encoded).unwrap();
    encoded
}
fn close(client: &mut MmsClient<Pipe>, server: &mut MmsConnection<Pipe>, refuse: bool) {
    client.close(80).unwrap();
    assert_eq!(client.state(), MmsClientState::Closing);
    let mut replied = false;
    let mut shutdown = false;
    for _ in 0..10000 {
        match client.poll(context(), 1).unwrap() {
            MmsClientEvent::Closed => {
                assert!(!refuse);
                return;
            }
            MmsClientEvent::CloseRefused => {
                assert!(refuse);
                return;
            }
            MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
            other => panic!("unexpected {other:?}"),
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
        ) {
            server
                .runner_mut()
                .respond_release::<std::io::Error>(if refuse {
                    Some(ReleaseResponseReason::NotFinished)
                } else {
                    None
                })
                .unwrap();
            replied = true;
        }
        if replied && !refuse && !shutdown {
            shutdown = server.shutdown_write().unwrap() == MmsShutdownStatus::Shutdown;
        }
    }
    panic!("close");
}

#[test]
fn sequential_identify_read_write_refusal_and_close() {
    let (mut client, mut server, stats) = pair();
    let limits = VariableAccessLimits::default();
    assert_eq!(client.identify(70).unwrap(), 1);
    assert!(matches!(client.close(80), Err(MmsClientError::Busy)));
    assert!(matches!(
        client.read(&read(), limits, 70),
        Err(MmsClientError::Busy)
    ));
    let data = request(&mut client, &mut server);
    assert_eq!(decode_confirmed_request(&data).unwrap().invoke_id, 1);
    let mut encoded = Vec::new();
    encode_identify_response(
        1,
        IdentifyResponse {
            vendor_name: b"peer",
            model_name: b"model",
            revision: b"1",
        },
        &mut encoded,
    )
    .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(
        matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Identified { invoke_id: 1, result } if result.vendor_name == b"peer")
    );
    // Invalid queue attempts preserve both Ready and the next invocation ID.
    let invalid = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(b"bad\n")]),
    };
    assert!(matches!(
        client.read(&invalid, limits, 70),
        Err(MmsClientError::Protocol(_))
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(client.read(&read(), limits, 70).unwrap(), 2);
    assert_eq!(
        decode_read_request(&request(&mut client, &mut server))
            .unwrap()
            .0,
        2
    );
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&read_response(2, vec![AccessResult::Failure(10)]))
        .unwrap();
    assert!(
        matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Read { invoke_id: 2, results } if results == vec![ReadResult::Failure(10)])
    );
    assert_eq!(client.state(), MmsClientState::Ready);

    let write = WriteRequest {
        variables: variables(),
        values: vec![Data::Boolean(true)],
    };
    assert_eq!(client.write(&write, limits, 70).unwrap(), 3);
    let wire = request(&mut client, &mut server);
    assert_eq!(decode_write_request(&wire).unwrap(), (3, write));
    encoded.clear();
    encode_write_response(3, &[WriteResult::Success], &mut encoded);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(
        matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Write { invoke_id: 3, results } if results == vec![WriteResult::Success])
    );
    close(&mut client, &mut server, true);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
    assert_eq!(client.read(&read(), limits, 70).unwrap(), 4);
    request(&mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&read_response(
            4,
            vec![AccessResult::Success(Data::Boolean(true))],
        ))
        .unwrap();
    assert!(
        matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Read { invoke_id: 4, results } if results == vec![ReadResult::Success(OwnedData::Boolean(true))])
    );
    close(&mut client, &mut server, false);
    assert_eq!(client.state(), MmsClientState::Closed);
    assert_eq!(stats.drops.get(), 1);
    assert!(matches!(
        client.identify(70),
        Err(MmsClientError::NotReady(MmsClientState::Closed))
    ));
    assert!(matches!(
        client.poll(context(), 1000).unwrap(),
        MmsClientEvent::Closed
    ));
}

#[test]
fn wrong_id_service_count_and_duplicate_are_terminal() {
    for mode in 0..4 {
        let (mut client, mut server, stats) = pair();
        client
            .read(&read(), VariableAccessLimits::default(), 70)
            .unwrap();
        request(&mut client, &mut server);
        let mut encoded = read_response(
            if mode == 0 { 99 } else { 1 },
            if mode == 2 {
                vec![]
            } else {
                vec![AccessResult::Success(Data::Boolean(false))]
            },
        );
        if mode == 1 {
            encoded.clear();
            encode_identify_response(
                1,
                IdentifyResponse {
                    vendor_name: b"peer",
                    model_name: b"model",
                    revision: b"1",
                },
                &mut encoded,
            )
            .unwrap();
        }
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&encoded)
            .unwrap();
        if mode == 3 {
            assert!(matches!(
                next(&mut client, &mut server).unwrap(),
                MmsClientEvent::Read { .. }
            ));
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&encoded)
                .unwrap();
        }
        let error = next(&mut client, &mut server).unwrap_err();
        match (mode, error) {
            (0 | 1, MmsClientError::Protocol(_))
            | (
                2,
                MmsClientError::ResultCount {
                    expected: 1,
                    actual: 0,
                },
            )
            | (3, MmsClientError::Unexpected(_)) => {}
            other => panic!("wrong error: {other:?}"),
        }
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
fn delivered_write_timeout_or_cancellation_never_replays() {
    for cancel in [false, true] {
        let (mut client, mut server, stats) = pair();
        client
            .write(
                &WriteRequest {
                    variables: variables(),
                    values: vec![Data::Boolean(true)],
                },
                VariableAccessLimits::default(),
                20,
            )
            .unwrap();
        assert_eq!(
            decode_write_request(&request(&mut client, &mut server))
                .unwrap()
                .0,
            1
        );
        let cancellation = CancellationToken::default();
        if cancel {
            cancellation.cancel();
        }
        let error = client
            .poll(OperationContext::new(1000, &Clock, &cancellation), 20)
            .unwrap_err();
        assert!(matches!(
            (cancel, error),
            (false, MmsClientError::RequestTimeout(1))
                | (
                    true,
                    MmsClientError::Stopped(openiec61850_platform::OperationStop::Cancelled)
                )
        ));
        assert_eq!(stats.drops.get(), 1);
        let writes = stats.writes.get();
        assert!(matches!(
            client.poll(context(), 1),
            Err(MmsClientError::AlreadyFailed)
        ));
        assert!(matches!(
            client.write(
                &WriteRequest {
                    variables: variables(),
                    values: vec![Data::Boolean(true)]
                },
                VariableAccessLimits::default(),
                80
            ),
            Err(MmsClientError::NotReady(MmsClientState::Failed))
        ));
        assert_eq!(stats.writes.get(), writes);
    }
}

mod negative;
mod services;

mod reports;

mod abort;
mod conclude;
mod discovery;

mod conclude_reports;

mod async_compound;
mod async_control;
mod async_services;
mod async_settings;
mod async_upload;
mod async_urcb;
mod brcb;
mod brcb_lifecycle;
mod download;
mod rcb;
mod settings;

#[derive(Default)]
struct TestIedWake {
    arms: usize,
    disarms: usize,
}
impl crate::ied::asynchronous::IedWake<Pipe> for TestIedWake {
    fn arm(&mut self, stream: Option<&Pipe>, _: &std::task::Waker, wake_at_ms: u64) {
        assert!(stream.is_some());
        assert!(wake_at_ms <= 100);
        self.arms += 1;
    }
    fn disarm(&mut self) {
        self.disarms += 1;
    }
}
#[test]
fn async_association_registers_the_transport_until_completion() {
    use crate::ied::IedClient;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    for accepted in [true, false] {
        let (connection, mut server, stats) = unassociated(false);
        let (stream, runner) = connection.into_parts();
        let driver =
            MmsClientConnect::new(stream, runner, ClientConnectOptions::default(), 80).unwrap();
        let mut client =
            IedClient::from_mms(MmsClient::new(driver), VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        {
            let mut adapter = client.asynchronous(&mut wake);
            let mut future = std::pin::pin!(adapter.associate(context()));
            let mut cx = Context::from_waker(Waker::noop());
            let mut completed = false;
            for _ in 0..10000 {
                if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
                    assert_eq!(result.is_ok(), accepted, "{result:?}");
                    completed = true;
                    break;
                }
                if matches!(
                    server.pump(context(), 1).unwrap(),
                    MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
                ) {
                    answer_association(&mut server, accepted);
                }
            }
            assert!(completed);
        }
        assert!(wake.arms > 1);
        assert_eq!(wake.disarms, 1);
        assert_eq!(stats.drops.get(), usize::from(!accepted));
        assert_eq!(
            client.state(),
            if accepted {
                MmsClientState::Ready
            } else {
                MmsClientState::Failed
            }
        );
    }
}

#[test]
fn ied_future_drop_abandons_pending_transport_but_unpolled_future_does_not() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let (client, _server, stats) = pair();
    let mut client = crate::ied::IedClient::from_mms(client, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    {
        let mut adapter = client.asynchronous(&mut wake);
        drop(adapter.identify(context()));
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(wake.arms, 0);
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut operation = Box::pin(adapter.identify(context()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(operation.as_mut().poll(&mut cx), Poll::Pending));
    }
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(stats.drops.get(), 1);
    assert!(wake.arms > 0);
    assert_eq!(wake.disarms, 1);
}
#[test]
fn ied_future_returns_correlated_identity_and_preserves_connection() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let (client, mut server, _) = pair();
    let mut client = crate::ied::IedClient::from_mms(client, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut operation = Box::pin(adapter.identify(context()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut completed = false;
        for _ in 0..10000 {
            if let Poll::Ready(result) = operation.as_mut().poll(&mut cx) {
                assert_eq!(result.unwrap().vendor_name, b"async-peer");
                completed = true;
                break;
            }
            if let MmsPumpStatus::Event(MmsEvent::Data(request)) =
                server.pump(context(), 1).unwrap()
            {
                let id = decode_confirmed_request(&request).unwrap().invoke_id;
                let mut response = Vec::new();
                encode_identify_response(
                    id,
                    IdentifyResponse {
                        vendor_name: b"async-peer",
                        model_name: b"test",
                        revision: b"1",
                    },
                    &mut response,
                )
                .unwrap();
                server
                    .runner_mut()
                    .queue_data::<std::io::Error>(&response)
                    .unwrap();
            }
        }
        assert!(completed);
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn pending_reverse_file_reply_observes_original_deadline_and_cancellation() {
    use crate::file_service as f;

    for cancel in [false, true] {
        let (mut client, mut server, stats) = pair();
        let name = f::FileName {
            components: vec![b"source"],
        };
        let limits = f::FileLimits::default();
        let id = client.obtain_file(&name, &name, limits, 70).unwrap();
        request(&mut client, &mut server);
        let mut open = Vec::new();
        f::encode_file_open_request(9, &name, 0, limits, &mut open).unwrap();
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&open)
            .unwrap();
        assert!(matches!(
            next(&mut client, &mut server).unwrap(),
            MmsClientEvent::FileSourceRequest { invoke_id: 9, .. }
        ));
        assert!(matches!(
            client.poll(context(), 69),
            Err(MmsClientError::Busy)
        ));
        let cancellation = CancellationToken::default();
        if cancel {
            cancellation.cancel();
        }
        let error = client
            .poll(OperationContext::new(1000, &Clock, &cancellation), 70)
            .unwrap_err();
        match (cancel, error) {
            (false, MmsClientError::RequestTimeout(expired)) => assert_eq!(expired, id),
            (true, MmsClientError::Stopped(openiec61850_platform::OperationStop::Cancelled)) => {}
            (_, error) => panic!("unexpected upload error: {error:?}"),
        }
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
        assert!(client.reject_file_source(9, 1).is_err());
    }
}

#[test]
fn read_journal_checks_peer_budget_before_allocation_or_invocation() {
    use crate::journal::{JournalLimits, JournalQuery};
    use crate::variable_access::ObjectName;
    use openiec61850_alloc_profile::fail_after;

    let (mut client, mut server, counts) =
        pair_with_responder(responder_with_receive_limit(Some(128)));
    let limits = JournalLimits::default();
    let query = JournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: None,
        variables: &[&[b'x'; 160]],
        after: None,
    };
    let writes = counts.writes.get();
    assert!(matches!(
        fail_after(0, || client.read_journal(query, limits, 70)),
        Err(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::PduLimit(128)
        ))
    ));
    assert_eq!(counts.writes.get(), writes);
    let small = JournalQuery {
        variables: &[],
        ..query
    };
    assert_eq!(client.read_journal(small, limits, 70).unwrap(), 1);
    assert_eq!(
        decode_confirmed_request(&request(&mut client, &mut server))
            .unwrap()
            .invoke_id,
        1
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one reverse upload transcript proves request ID separation and final acknowledgement"
)]
fn obtain_file_reverse_ids_are_independent_and_ack_waits_for_final_response() {
    use crate::file_service as f;
    let (mut client, mut server, _) = pair_with_responder(responder_with_receive_limit(Some(128)));
    assert_eq!(client.negotiated().unwrap().local_detail_called, Some(128));
    let name = f::FileName {
        components: vec![b"source"],
    };
    let long_name = f::FileName {
        components: vec![&[b'x'; 160]],
    };
    let limits = f::FileLimits::default();
    for refusal in [
        client.file_open(&long_name, 0, limits, 70),
        client.file_rename(&name, &long_name, limits, 70),
        client.file_delete(&long_name, limits, 70),
        client.file_directory(None, Some(&long_name), limits, 70),
        client.obtain_file(&name, &long_name, limits, 70),
    ] {
        assert!(matches!(
            refusal,
            Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::PduLimit(128)
            ))
        ));
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    let id = client
        .obtain_file(&name, &name, f::FileLimits::default(), 70)
        .unwrap();
    assert_eq!(id, 1);
    assert_eq!(
        decode_confirmed_request(&request(&mut client, &mut server))
            .unwrap()
            .service
            .tag_number,
        46
    );
    let mut encoded = Vec::new();
    // Peer is allowed to use the SAME invoke ID in its independent calling direction.
    f::encode_file_open_request(id, &name, 0, f::FileLimits::default(), &mut encoded).unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(
        matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::FileSourceRequest {
        invoke_id, request: f::FileSourceRequest::Open { position: 0, .. }
    } if invoke_id == id)
    );
    client
        .respond_file_source(
            id,
            f::FileSourceResponse::Open(f::FileOpenResponse {
                frsm_id: 1,
                attributes: f::FileAttributes {
                    size: 3,
                    last_modified: None,
                },
            }),
        )
        .unwrap();
    assert_eq!(
        f::decode_file_open_response(&request(&mut client, &mut server))
            .unwrap()
            .1
            .attributes
            .size,
        3
    );
    assert_eq!(client.state(), MmsClientState::Busy);
    let probe = [0xa5; 160];
    let budget = client
        .file_source_read_budget(id, &probe, probe.len(), f::FileLimits::default())
        .unwrap();
    assert_eq!(
        f::measure_file_response(
            id,
            f::BorrowedFileResponse::Read(f::FileReadResponse {
                data: &probe[..budget],
                more_follows: true,
            }),
            f::FileLimits::default()
        )
        .unwrap(),
        128
    );
    let final_budget = client
        .file_source_read_budget(id, &probe, budget, f::FileLimits::default())
        .unwrap();
    assert_eq!(final_budget, budget - 1);
    assert_eq!(
        client
            .file_source_read_budget(id, &[], 0, f::FileLimits::default())
            .unwrap(),
        0
    );
    assert!(matches!(
        client.file_source_read_budget(id, &[], 1, f::FileLimits::default()),
        Err(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::PduLimit(128)
        ))
    ));
    encoded.clear();
    f::encode_file_read_request(id, 1, &mut encoded);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::FileSourceRequest {
            request: f::FileSourceRequest::Read(1),
            ..
        }
    ));
    assert!(
        client
            .respond_file_source(id + 1, f::FileSourceResponse::Close)
            .is_err()
    );
    assert!(matches!(
        client.respond_file_source(
            id,
            f::FileSourceResponse::Read(f::FileReadResponse {
                data: &[0xa5; 160],
                more_follows: false,
            }),
        ),
        Err(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::PduLimit(128)
        ))
    ));
    assert_eq!(client.state(), MmsClientState::Busy);
    assert!(matches!(
        client.poll(context(), 1),
        Err(MmsClientError::Busy)
    ));
    assert_eq!(client.state(), MmsClientState::Busy);
    client
        .respond_file_source(
            id,
            f::FileSourceResponse::Read(f::FileReadResponse {
                data: b"abc",
                more_follows: false,
            }),
        )
        .unwrap();
    assert_eq!(
        f::decode_file_read_response(&request(&mut client, &mut server), f::FileLimits::default())
            .unwrap()
            .1
            .data,
        b"abc"
    );
    encoded.clear();
    f::encode_file_close_request(id, 1, &mut encoded);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::FileSourceRequest {
            request: f::FileSourceRequest::Close(1),
            ..
        }
    ));
    client
        .respond_file_source(id, f::FileSourceResponse::Close)
        .unwrap();
    f::decode_file_close_response(&request(&mut client, &mut server)).unwrap();
    encoded.clear();
    f::encode_obtain_file_response(id, &mut encoded);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::Service {
            result: crate::client::ServiceResult::FileObtained,
            ..
        }
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
}

mod data_set_scan;
mod directory;
mod file_management;
mod local_download;
mod logs;
#[cfg(feature = "scl")]
mod multicast_schema;
#[cfg(feature = "scl")]
mod schema_snapshot;
mod upload;

mod control_open;
mod control_polling;
