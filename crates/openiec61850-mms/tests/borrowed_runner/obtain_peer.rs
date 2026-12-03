//! Independent upstream source against the fixed-buffer destination.
use super::*;
use openiec61850_mms::{
    confirmed::decode_identify_request,
    error_pdu::{
        ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ServiceError, encode_confirmed_error_into,
    },
    file_service::*,
    server::obtain_file::{CallerObtainFile, CallerObtainFileError},
};
use openiec61850_osi::TpktReceiveStatus;
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock, TcpError};
use std::{
    net::TcpListener,
    process::{Child, Command},
    time::Duration,
};

struct Peer(Child);
const OVER_BUDGET_SOURCE: &str =
    "source-name-that-exceeds-a-sixty-four-byte-reverse-open-pdu-budget.bin";

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "Requires run-file-peer-test.py --caller-destination and pinned upstream client"]
#[allow(
    clippy::too_many_lines,
    reason = "Keep independent association, transfer and cleanup assertions together"
)]
fn pinned_upstream_caller_obtain_file() {
    let executable = std::env::var_os("OPENIEC61850_OBTAIN_PEER").unwrap();
    let root = std::env::var_os("OPENIEC61850_OBTAIN_SOURCE").unwrap();
    let mut storage = vec![0; 65_539];
    for (source, size, accepted, expected_calls, expire_after_open) in [
        ("empty.bin", 0, false, 0, false),
        ("refused.bin", 3, false, 2, false),
        ("expired.bin", 3, false, 0, true),
        ("cancelled.bin", 3, false, 0, false),
        ("cancelled-read.bin", 1541, false, 0, false),
        ("disconnected.bin", 1541, false, 0, false),
        ("chunk-limit.bin", 1541, false, 0, false),
        ("workspace-limit.bin", 1541, false, 0, false),
        ("rejected-read.bin", 1541, false, 1, false),
        (OVER_BUDGET_SOURCE, 3, false, 0, false),
        ("data.bin", 1541, true, 1, false),
        ("large.bin", 65_539, true, 1, false),
    ] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let cancel_reads = match source {
            "cancelled.bin" => Some(0),
            "cancelled-read.bin" => Some(2),
            _ => None,
        };
        let disconnect = source == "disconnected.bin";
        let over_budget = source == OVER_BUDGET_SOURCE;
        let reject = source == "rejected-read.bin";
        let retry = source == "refused.bin" || reject;
        let chunk_limit = match source {
            "chunk-limit.bin" => 1,
            "large.bin" => 256,
            _ => 8,
        };
        let workspace_limit = source == "workspace-limit.bin";
        let capacity = if workspace_limit { 512 } else { storage.len() };
        let fault = cancel_reads
            .map(|reads| reads.to_string())
            .or_else(|| disconnect.then(|| "disconnect".to_owned()))
            .or_else(|| reject.then(|| "reject".to_owned()));
        let mut command = if let Some(fault) = &fault {
            let mut proxy = Command::new(std::env::var_os("OPENIEC61850_OBTAIN_PYTHON").unwrap());
            proxy
                .arg(std::env::var_os("OPENIEC61850_OBTAIN_CANCEL_PROXY").unwrap())
                .arg(&port)
                .arg(&executable)
                .arg(fault);
            proxy
        } else {
            let mut direct = Command::new(&executable);
            direct.arg(&port);
            direct
        };
        command.arg(&root).arg(source);
        if fault.is_none() {
            command.arg(if over_budget {
                "budget"
            } else if accepted {
                "success"
            } else if retry {
                "retry"
            } else {
                "refused"
            });
        }
        let mut peer = Peer(command.spawn().unwrap());
        let clock = SystemMonotonicClock::default();
        let deadline = clock.now_ms() + if source == "large.bin" { 30_000 } else { 6000 };
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(error) => panic!("accept: {error}"),
            }
            assert!(clock.now_ms() < deadline && peer.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(1));
        };
        let mut stream = StdTcpStream::from_connected(stream).unwrap();
        let (mut transport, mut upper) = (Storage::new(), UpperStorage::<2048>::new());
        let mut policy = policy();
        policy.services_supported = BitString {
            unused_bits: 5,
            bytes: &[0x20, 0, 0, 0, 0, 2, 0, 0, 0, 0xe0],
        };
        let mut runner = server_with_session(
            &mut transport,
            &mut upper,
            2048,
            policy,
            SessionRunnerConfig {
                maximum_ssdu_len: 2048,
                maximum_segment_payload: 2048,
                ..session_config(true)
            },
        );
        runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .set_extended_peer_size_offers::<TcpError>(true)
            .unwrap();
        let mut scratch = [0; 128];
        let source_parts = [source.as_bytes()];
        let destination_parts = [b"destination".as_slice()];
        let source_name = BorrowedFileName::from_slice(&source_parts);
        let destination = BorrowedFileName::from_slice(&destination_parts);
        let mut transfer: Option<CallerObtainFile<'_, '_>> = None;
        let mut retry_storage = [0; 1600];
        let mut workspaces = [&mut storage[..capacity], &mut retry_storage[..]].into_iter();
        let mut reverse = 1;
        let mut calls = 0;
        let mut finished = false;
        let mut follow_up_done = fault.is_some() && !reject;
        let context = OperationContext::new(deadline, &clock, &NeverCancel);
        while clock.now_ms() < deadline {
            if let Some(status) = peer.0.try_wait().unwrap() {
                assert!(
                    status.success() && finished && follow_up_done && calls == expected_calls,
                    "{source}: {status}"
                );
                break;
            }
            if finished && follow_up_done {
                runner.drain_transmit(&mut stream, context).unwrap();
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            let step = runner.poll_next(&mut stream, context).unwrap();
            if step.io.receive == Some(TpktReceiveStatus::EndOfStream) {
                assert!(disconnect && reverse == 4 && calls == 0);
                assert!(transfer.take().is_some());
                assert!(peer.0.wait().unwrap().success());
                finished = true;
                break;
            }
            match step.event {
                Some(BorrowedMmsEvent::AssociationRequested { .. }) => {
                    runner
                        .respond::<TcpError>(
                            Some(&[3, 4]),
                            Some(&[2]),
                            BorrowedContextResults::from_slice(&results()),
                            &response(AssociateResult::Accepted),
                        )
                        .unwrap();
                }
                Some(BorrowedMmsEvent::Data(_)) if finished => {
                    let mut identify =
                        |request: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
                            let id = decode_identify_request(request).unwrap();
                            Ok(encode_identify_response_into(
                                id,
                                IdentifyResponse {
                                    vendor_name: b"open-libiec61850",
                                    model_name: b"caller-memory",
                                    revision: b"1",
                                },
                                output,
                            )
                            .unwrap())
                        };
                    runner
                        .dispatch_received_pdu::<TcpError, _>(&mut scratch, &mut identify)
                        .unwrap();
                    follow_up_done = true;
                    finished = !retry;
                }
                Some(BorrowedMmsEvent::Data(_)) => {
                    if let Some(upload) = transfer.as_mut() {
                        if cancel_reads.is_some() && runner.received_payload().unwrap()[0] == 0x85 {
                            upload.accept_cancel(&mut runner, &mut scratch).unwrap();
                            continue;
                        }
                        let (_, bytes) = runner.validate_server_response::<TcpError>().unwrap();
                        if size == 0 {
                            // Upstream rejects FileOpen at offset zero for an empty file.
                            let error = openiec61850_mms::error_pdu::decode_confirmed_error(bytes)
                                .expect("upstream FileOpen position error");
                            assert_eq!(error.invoke_id, 1);
                            assert_eq!(error.service_error.error_class.class, 11);
                            assert_eq!(error.service_error.error_class.value, 5);
                        } else if reject && reverse == 4 {
                            let rejected =
                                openiec61850_mms::error_pdu::decode_reject(bytes).unwrap();
                            assert_eq!(rejected.original_invoke_id, Some(3));
                            assert_eq!(rejected.reason.pdu_type, 1);
                        } else {
                            assert_ne!(bytes.first(), Some(&0xa2), "{source}: reverse error");
                        }
                        upload.accept_reply(&mut runner).unwrap();
                        if expire_after_open && reverse == 2 {
                            let now = clock.now_ms();
                            assert!(upload.expire(now, now));
                        }
                    } else if over_budget {
                        assert_eq!(runner.transmit_pdu_limit(), 64);
                        assert_eq!(
                            CallerObtainFile::preflight_begin(&runner, FileLimits::default()),
                            Err(CallerObtainFileError::Runner(
                                BorrowedMmsRunnerError::PduLimit(64)
                            ))
                        );
                        let invoke_id = runner.begin_deferred_request::<TcpError>().unwrap();
                        let length = encode_confirmed_error_into(
                            ConfirmedErrorPdu {
                                invoke_id,
                                modifier_position: None,
                                service_error: ServiceError {
                                    error_class: ErrorClass {
                                        class: 11,
                                        value: 0,
                                    },
                                    additional_code: None,
                                    additional_description: None,
                                    service_specific_information: None,
                                },
                            },
                            ErrorPduLimits::default(),
                            &mut scratch,
                        )
                        .unwrap();
                        runner
                            .complete_deferred_response::<TcpError>(&scratch[..length])
                            .unwrap();
                        finished = true;
                        continue;
                    } else {
                        transfer = Some(
                            CallerObtainFile::begin(
                                &mut runner,
                                source_name,
                                destination,
                                workspaces.next().expect("one workspace per transfer"),
                                FileLimits::default(),
                                chunk_limit,
                            )
                            .unwrap(),
                        );
                    }
                    let upload = transfer.as_mut().unwrap();
                    let should_publish = accepted || (retry && follow_up_done);
                    match upload.finish(&mut runner, &mut scratch, |name, bytes| {
                        calls += 1;
                        assert_eq!(name, destination);
                        assert_eq!(bytes.len(), size);
                        assert!(
                            bytes
                                .iter()
                                .enumerate()
                                .all(|(i, &byte)| byte == u8::try_from(i % 251).unwrap())
                        );
                        should_publish
                    }) {
                        Ok(result) => {
                            assert_eq!(result, should_publish);
                            if reject && !follow_up_done {
                                assert_eq!(reverse, 5);
                                assert_eq!(calls, 0);
                            }
                            transfer = None;
                            finished = true;
                        }
                        Err(
                            openiec61850_mms::server::obtain_file::CallerObtainFileError::State,
                        ) => {
                            upload
                                .queue_next(&mut runner, reverse, &mut scratch)
                                .unwrap();
                            reverse += 1;
                        }
                        Err(error) => panic!("finish: {error:?}"),
                    }
                }
                None => (),
                other => panic!("unexpected event: {other:?}"),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            peer.0
                .try_wait()
                .unwrap()
                .is_some_and(|status| status.success())
        );
        assert!(finished && follow_up_done && calls == expected_calls);
        if size == 0 {
            assert_eq!(reverse, 2, "upstream refused Open before any Read or Close");
        }
        if accepted {
            assert!(reverse > 4, "expected several reverse FileRead turns");
        }
        if expire_after_open || cancel_reads.is_some() || workspace_limit {
            assert_eq!(reverse, 3 + cancel_reads.unwrap_or(0));
        }
        if chunk_limit == 1 {
            assert_eq!(reverse, 4, "expected only Open, one Read, and Close");
        }
        if over_budget {
            assert_eq!(reverse, 1, "no reverse request was admitted");
        }
        let outcome = match (accepted, retry) {
            (true, _) => "committed",
            (false, true) => "committed-on-retry",
            (false, false) => "refused",
        };
        println!("PASS caller destination {source} bytes={size} outcome={outcome}");
    }
}
