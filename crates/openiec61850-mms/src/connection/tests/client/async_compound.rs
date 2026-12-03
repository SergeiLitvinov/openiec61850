//! Fragmented runtime-neutral whole-workflow futures and original-owner drop recovery.
use super::*;
use crate::{
    file_service as f,
    ied::{
        IedClient,
        blocking::IedError,
        files::{DirectoryLimits, FileTransferLimits, RemoteFilePath},
        logs::LogQueryLimits,
    },
    journal::*,
    variable_access::information_report::*,
};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

fn query() -> JournalQuery<'static> {
    JournalQuery {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$log",
        },
        start: None,
        stop: None,
        variables: &[b"value"],
        after: None,
    }
}
pub(super) fn drive<T>(
    future: impl Future<Output = Result<T, IedError<std::io::Error>>>,
    server: &mut MmsConnection<Pipe>,
    mut respond: impl FnMut(&mut MmsConnection<Pipe>, Vec<u8>),
) -> Result<T, IedError<std::io::Error>> {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..10000 {
        if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
            return result;
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(request)) = server.pump(context(), 1).unwrap() {
            respond(server, request);
        }
    }
    panic!("compound future did not complete");
}
pub(super) fn send(server: &mut MmsConnection<Pipe>, bytes: &[u8]) {
    server
        .runner_mut()
        .queue_data::<std::io::Error>(bytes)
        .unwrap();
}
pub(super) fn report() -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"events")),
            results: vec![AccessResult::Success(Data::Boolean(true))],
        },
        InformationReportLimits::default(),
        &mut bytes,
    )
    .unwrap();
    bytes
}
#[test]
fn async_download_uses_original_chunks_close_and_report_delivery() {
    for mode in 0..3 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let reports = std::cell::Cell::new(0);
        let (mut reads, mut closes) = (0, 0);
        let data: &[u8] = if mode == 0 { b"" } else { b"abc" };
        let path = RemoteFilePath::parse("sub/file").unwrap();
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            adapter
                .on_report(InformationReportLimits::default(), |_| {
                    reports.set(reports.get() + 1);
                })
                .unwrap();
            drive(
                adapter.download(
                    &path,
                    FileTransferLimits {
                        max_bytes: if mode == 2 { 1 } else { 3 },
                        ..Default::default()
                    },
                    context(),
                ),
                &mut server,
                |server, request| {
                    let (id, message) =
                        f::decode_file_source_request(&request, f::FileLimits::default()).unwrap();
                    let mut out = Vec::new();
                    match message {
                        f::FileSourceRequest::Open { .. } => {
                            assert_eq!(id, 1);
                            send(server, &report());
                            f::encode_file_open_response(
                                id,
                                f::FileOpenResponse {
                                    frsm_id: 7,
                                    attributes: f::FileAttributes {
                                        size: u32::try_from(data.len()).unwrap(),
                                        last_modified: None,
                                    },
                                },
                                &mut out,
                            );
                        }
                        f::FileSourceRequest::Read(7) => {
                            reads += 1;
                            let bytes = if data.is_empty() {
                                data
                            } else if reads == 1 {
                                &data[..1]
                            } else {
                                &data[1..]
                            };
                            f::encode_file_read_response(
                                id,
                                f::FileReadResponse {
                                    data: bytes,
                                    more_follows: !data.is_empty() && reads == 1,
                                },
                                &mut out,
                            );
                        }
                        f::FileSourceRequest::Close(7) => {
                            closes += 1;
                            f::encode_file_close_response(id, &mut out);
                        }
                        _ => panic!("unexpected file request"),
                    }
                    send(server, &out);
                },
            )
        };
        if mode == 2 {
            assert!(result.is_err());
            assert_eq!(reads, 0);
        } else {
            assert_eq!(result.unwrap(), data);
        }
        assert_eq!(closes, 1);
        assert_eq!(reports.get(), 1);
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
        assert_eq!(wake.disarms, 1);
    }
}
#[test]
fn async_directory_retains_original_marker_and_rejects_duplicate_whole_result() {
    for duplicate in [false, true] {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let mut pages = 0;
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.file_directory(None, DirectoryLimits::default(), context()),
                &mut server,
                |server, request| {
                    pages += 1;
                    let name: &[u8] = if pages == 1 || duplicate { b"a" } else { b"b" };
                    let mut expected = Vec::new();
                    let marker = f::FileName {
                        components: vec![b"a"],
                    };
                    f::encode_file_directory_request(
                        pages,
                        None,
                        (pages == 2).then_some(&marker),
                        f::FileLimits::default(),
                        &mut expected,
                    )
                    .unwrap();
                    assert_eq!(request, expected);
                    let mut out = Vec::new();
                    f::encode_file_directory_response(
                        pages,
                        &f::FileDirectoryResponse {
                            entries: vec![f::DirectoryEntry {
                                name: f::FileName {
                                    components: vec![name],
                                },
                                attributes: f::FileAttributes {
                                    size: 7,
                                    last_modified: None,
                                },
                            }],
                            more_follows: pages == 1,
                        },
                        f::FileLimits::default(),
                        &mut out,
                    )
                    .unwrap();
                    send(server, &out);
                },
            )
        };
        assert_eq!(pages, 2);
        if duplicate {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().len(), 2);
        }
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(wake.disarms, 1);
    }
}
#[test]
fn async_journal_checks_original_query_cursor_and_signed_remaining_count() {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let mut pages = 0;
    let result = {
        let mut adapter = client.asynchronous(&mut wake);
        drive(adapter.query_log(JournalQuery { stop: Some(JournalStop::Entries(-2)), ..query() },
            LogQueryLimits::default(), context()), &mut server, |server, request| {
            pages += 1;
            let (id, decoded) = decode_read_journal_request(&request, JournalLimits::default()).unwrap();
            assert_eq!(id, pages);
            assert_eq!(decoded.name, query().name);
            assert_eq!(decoded.variables, query().variables);
            assert!(matches!(decoded.stop, Some(JournalStop::Entries(n)) if n == if pages == 1 { -2 } else { -1 }));
            if pages == 2 { assert_eq!(decoded.after.unwrap().entry_id, [2]); }
            let entry = if pages == 1 { 2 } else { 1 };
            let mut out = Vec::new();
            encode_read_journal_response(id, &[JournalDataEntry { entry_id: vec![entry],
                time: vec![0,0,0,entry,0,1], variables: vec![(b"value".to_vec(), vec![0x83,1,1])] }],
                true, JournalLimits::default(), &mut out).unwrap();
            send(server, &out);
        }).unwrap()
    };
    assert_eq!(result.len(), 2);
    assert_eq!(pages, 2);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(wake.disarms, 1);
}
#[test]
fn all_compound_unpolled_and_dropped_pending_futures_preserve_admission_contracts() {
    for service in 0..3 {
        let (mms, _server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let path = RemoteFilePath::parse("file").unwrap();
        let writes = stats.writes.get();
        for poll in [false, true] {
            assert_eq!(client.state(), MmsClientState::Ready);
            assert_eq!(stats.writes.get(), writes);
            assert_eq!(wake.arms, 0);
            assert_eq!(wake.disarms, 0);
            let mut adapter = client.asynchronous(&mut wake);
            let mut operation = Box::pin(async {
                match service {
                    0 => adapter
                        .download(&path, FileTransferLimits::default(), context())
                        .await
                        .map(|_| ()),
                    1 => adapter
                        .file_directory(None, DirectoryLimits::default(), context())
                        .await
                        .map(|_| ()),
                    _ => adapter
                        .query_log(query(), LogQueryLimits::default(), context())
                        .await
                        .map(|_| ()),
                }
            });
            if poll {
                assert!(
                    operation
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
        }
        assert_eq!(client.state(), MmsClientState::Disconnected);
        assert_eq!(stats.drops.get(), 1);
        assert_eq!(wake.disarms, 1);
    }
}
#[test]
fn expired_compound_context_does_not_queue_or_arm() {
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let writes = stats.writes.get();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.file_directory(
            None,
            DirectoryLimits::default(),
            context().with_deadline(1),
        ));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(wake.arms, 0);
    assert_eq!(wake.disarms, 0);
}

#[test]
fn missing_compound_report_handler_abandons_original_transport() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    client
        .mms_mut()
        .enable_information_reports(InformationReportLimits::default())
        .unwrap();
    let mut wake = TestIedWake::default();
    let result = {
        let mut adapter = client.asynchronous(&mut wake);
        drive(
            adapter.file_directory(None, DirectoryLimits::default(), context()),
            &mut server,
            |server, _| send(server, &report()),
        )
    };
    assert!(matches!(
        result,
        Err(IedError::Invalid("report handler required"))
    ));
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn pending_compound_cancellation_preserves_failure_and_disarms_once() {
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let cancellation = CancellationToken::default();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.query_log(
            query(),
            LogQueryLimits::default(),
            OperationContext::new(100, &Clock, &cancellation),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        cancellation.cancel();
        assert!(matches!(
            future.as_mut().poll(&mut cx),
            Poll::Ready(Err(IedError::Client(MmsClientError::Stopped(
                openiec61850_platform::OperationStop::Cancelled
            ))))
        ));
    }
    assert_eq!(client.state(), MmsClientState::Failed);
    assert!(client.mms_mut().transport().is_none());
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn async_definitive_journal_negative_retires_without_drop_disconnect() {
    use crate::error_pdu::*;
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let result = {
        let mut adapter = client.asynchronous(&mut wake);
        drive(
            adapter.query_log(query(), LogQueryLimits::default(), context()),
            &mut server,
            |server, request| {
                let id = decode_confirmed_request(&request).unwrap().invoke_id;
                let mut out = Vec::new();
                encode_confirmed_error(
                    ConfirmedErrorPdu {
                        invoke_id: id,
                        modifier_position: None,
                        service_error: ServiceError {
                            error_class: ErrorClass { class: 7, value: 2 },
                            additional_code: None,
                            additional_description: None,
                            service_specific_information: None,
                        },
                    },
                    &mut out,
                )
                .unwrap();
                send(server, &out);
            },
        )
    };
    assert!(matches!(result, Err(IedError::Negative(_))));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
    assert_eq!(wake.disarms, 1);
}
