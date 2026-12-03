//! Independent native peer around original fixed history/RCB engines; OS transport is host-only.
#![allow(
    dead_code,
    unused_imports,
    reason = "Reuse original caller protocol storage fixture"
)]
include!("../support/borrowed_mms.rs");
use super::{EMPTY, header, member, service};
use openiec61850_mms::server::*;
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock, TcpError};
use std::{
    net::TcpListener,
    process::{Child, Command},
    time::{Duration, Instant},
};
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
#[test]
#[ignore = "Requires separately built pinned upstream C history client"]
fn pinned_upstream_brcb_history_client() {
    let executable =
        std::env::var_os("OPENIEC61850_BRCB_HISTORY_CLIENT").expect("native peer executable");
    for segmented in [false, true] {
        run(&executable, segmented, false);
    }
    run(&executable, true, true);
}
fn append(history: &mut CallerBrcbReportRuntime<'_, '_>, n: u8, segmented: bool) {
    let values = [[n; 50], [n + 1; 50], [n + 2; 50]];
    let members = core::array::from_fn::<_, 3, _>(|i| {
        member(
            i,
            openiec61850_mms::data::BorrowedData::OctetString(&values[i]),
        )
    });
    if segmented {
        history
            .append(header(3), &[0, 0, 0, n, 0, 0], &members, &mut [0])
            .unwrap();
    } else {
        history
            .append(
                header(1),
                &[0, 0, 0, n, 0, 0],
                &[member(
                    0,
                    openiec61850_mms::data::BorrowedData::Boolean(!n.is_multiple_of(2)),
                )],
                &mut [0],
            )
            .unwrap();
    }
}
fn run(executable: &std::ffi::OsStr, segmented: bool, interrupted: bool) {
    service::with_runtime(|runtime, history| {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut child = Guard(
            Command::new(executable)
                .arg("127.0.0.1")
                .arg(listener.local_addr().unwrap().port().to_string())
                .args(if interrupted {
                    &["--interrupted"][..]
                } else if segmented {
                    &["--segmented"][..]
                } else {
                    &[]
                })
                .spawn()
                .unwrap(),
        );
        let clock = SystemMonotonicClock::default();
        let start = Instant::now();
        let principal = CallerBrcbPrincipal::new(&[127, 0, 0, 1]).unwrap();
        for generation in 1..=2 {
            let owner = CallerMmsReportAssociation { id: 1, generation };
            let socket = loop {
                if let Ok((stream, _)) = listener.accept() {
                    break stream;
                }
                assert!(start.elapsed() < Duration::from_secs(20), "accept timeout");
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "peer exited before reconnect"
                );
                std::thread::sleep(Duration::from_millis(1));
            };
            let mut socket = StdTcpStream::from_connected(socket).unwrap();
            let (mut storage, mut upper) = (Storage::new(), Upper::new());
            let mut runner = server_with_session(
                &mut storage,
                &mut upper,
                1024,
                policy(),
                session_config(true),
            );
            runner
                .acse_mut()
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .set_extended_peer_size_offers::<TcpError>(true)
                .unwrap();
            let mut sent = 0;
            let mut captured = false;
            let mut partial_sent = false;
            let mut releasing = false;
            let mut reply = [0; 1024];
            loop {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "BRCB peer timed out"
                );
                let now = clock.now_ms();
                let context = OperationContext::new(now + 5000, &clock, &NeverCancel);
                if releasing {
                    if runner.drain_transmit(&mut socket, context).unwrap()
                        == TpktTransmitStatus::Idle
                    {
                        socket.shutdown_write().unwrap();
                        break;
                    }
                } else {
                    let turn = match runner.poll_next(&mut socket, context) {
                        Ok(turn) => turn,
                        Err(error) if generation == 1 && sent == 1 => {
                            let _ = error;
                            break;
                        }
                        Err(error) => panic!("BRCB transport {error:?}"),
                    };
                    if turn.io.receive == Some(TpktReceiveStatus::EndOfStream) {
                        break;
                    }
                    match turn.event {
                        Some(BorrowedMmsEvent::AssociationRequested { .. }) => runner
                            .respond::<TcpError>(
                                Some(&[3, 4]),
                                None,
                                BorrowedContextResults::from_slice(&results()),
                                &response(AssociateResult::Accepted),
                            )
                            .unwrap(),
                        Some(BorrowedMmsEvent::Data(_)) => {
                            let mut handler =
                                |request: BorrowedServerRequest<'_>, out: &mut [u8]| {
                                    service::serve(
                                        runtime,
                                        history,
                                        CallerMmsRcbServiceContext {
                                            association: owner,
                                            now,
                                        },
                                        principal,
                                        request,
                                        out,
                                    )
                                };
                            let mut mapper =
                                |_: BorrowedServerRequest<'_>, error: &CallerMmsRcbServiceError| {
                                    matches!(
                                        error,
                                        CallerMmsRcbServiceError::History(
                                            CallerBrcbHistoryError::EntryId
                                        )
                                    )
                                    .then_some(0)
                                };
                            let negative =
                                [openiec61850_mms::error_pdu::ErrorClass { class: 7, value: 3 }];
                            let mut responder = CallerMmsErrorResponder::new(
                                &mut handler,
                                &mut mapper,
                                &negative,
                                ServerServiceLimits::default(),
                            )
                            .unwrap();
                            let mut adapter = responder.adapter();
                            let result = runner
                                .dispatch_received_pdu::<TcpError, _>(&mut reply, &mut adapter);
                            assert!(
                                result.is_ok() || runner.prepared_response().is_some(),
                                "BRCB dispatch {result:?}"
                            );
                        }
                        Some(BorrowedMmsEvent::ConcludeRequested) => {
                            runner.respond_conclude::<TcpError>().unwrap();
                        }
                        Some(BorrowedMmsEvent::ReleaseRequested(_)) => {
                            runner
                                .respond_release::<TcpError>(release_response(
                                    ReleaseResponseReason::Normal,
                                ))
                                .unwrap();
                            releasing = true;
                        }
                        Some(BorrowedMmsEvent::Aborted(_)) => break,
                        _ => (),
                    }
                    if runner.prepared_response().is_some() {
                        let _ = runner.retry_prepared_response::<TcpError>();
                    }
                    if history.enabled() && !releasing {
                        if generation == 1 && !captured {
                            for n in 1..=3 {
                                append(history, n, segmented);
                            }
                            captured = true;
                        }
                        if generation == 2 || sent == 0 || (interrupted && !partial_sent) {
                            let mut packet = [0; 1024];
                            let receipt = {
                                let mut members = [EMPTY; 3];
                                let mut limits = openiec61850_mms::caller_ied::report::CallerIedReportEncodeLimits::default();
                                if segmented {
                                    limits.report.max_pdu_size = 170;
                                }
                                history
                                    .prepare_delivery(
                                        owner,
                                        header(1).options,
                                        &mut members,
                                        &mut [0],
                                        limits,
                                        &mut packet,
                                    )
                                    .unwrap()
                            };
                            if let Some(receipt) = receipt {
                                let report=openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(&packet[..receipt.length],Default::default()).unwrap();
                                if segmented {
                                    let decoded = openiec61850_mms::caller_ied::report::CallerIedReport::decode(
                                        report, openiec61850_mms::caller_ied::report::ReportClass::Buffered, 3).unwrap();
                                    assert!(decoded.subsequence.is_some());
                                    assert_eq!(decoded.members().count(), 1);
                                    assert_eq!(decoded.more_segments, receipt.more_segments);
                                }
                                if runner
                                    .queue_information_report::<TcpError>(
                                        report,
                                        Default::default(),
                                    )
                                    .is_ok()
                                {
                                    history.commit_delivery(receipt).unwrap();
                                    if generation == 1 && sent == 1 && receipt.more_segments {
                                        partial_sent = true;
                                    }
                                    if !receipt.more_segments {
                                        sent += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            runtime.disconnect(owner, clock.now_ms()).unwrap();
            history.disconnect(owner, clock.now_ms()).unwrap();
            if generation == 1 {
                assert_eq!(sent, 1);
                append(history, 4, segmented);
            } else {
                assert_eq!(sent, 3);
                assert!(history.history().is_empty());
            }
        }
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "C peer {status}");
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}
