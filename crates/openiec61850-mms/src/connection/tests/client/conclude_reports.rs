//! In-flight report ordering, refusal recovery and bounded Conclude reception.
use super::*;
use crate::error_pdu::{ErrorClass, ServiceError};
use crate::variable_access::information_report::InformationReportLimits;
use openiec61850_platform::OperationStop;

// Fixed Unconfirmed / InformationReport / VMD list "events" / BOOLEAN true.
const REPORT: &[u8] = b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01";

#[test]
fn async_close_delivers_report_and_allows_explicit_retry_after_refusal() {
    use crate::ied::{IedClient, blocking::IedError};
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    let (client, mut server, stats) = pair();
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let reports = std::cell::Cell::new(0);
    for refuse in [true, false] {
        server
            .runner_mut()
            .queue_data::<std::io::Error>(REPORT)
            .unwrap();
        {
            let mut adapter = client.asynchronous(&mut wake);
            adapter
                .on_report(InformationReportLimits::default(), |_| {
                    reports.set(reports.get() + 1);
                })
                .unwrap();
            let mut close = std::pin::pin!(adapter.close(context()));
            let mut cx = Context::from_waker(Waker::noop());
            let mut completed = false;
            let mut releasing = false;
            for _ in 0..10000 {
                if let Poll::Ready(result) = close.as_mut().poll(&mut cx) {
                    if refuse {
                        assert!(matches!(result, Err(IedError::ConcludeRefused(error))
                            if error.error_class == ErrorClass { class: 9, value: 1 }));
                    } else {
                        result.unwrap();
                    }
                    completed = true;
                    break;
                }
                match server.pump(context(), 1).unwrap() {
                    MmsPumpStatus::Event(MmsEvent::ConcludeRequested) if refuse => {
                        server
                            .runner_mut()
                            .reject_conclude::<std::io::Error>(ServiceError {
                                error_class: ErrorClass { class: 9, value: 1 },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            })
                            .unwrap();
                    }
                    MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => {
                        server
                            .runner_mut()
                            .respond_conclude::<std::io::Error>()
                            .unwrap();
                    }
                    MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }) => {
                        assert!(!refuse);
                        server
                            .runner_mut()
                            .respond_release::<std::io::Error>(None)
                            .unwrap();
                        releasing = true;
                    }
                    MmsPumpStatus::Progress
                    | MmsPumpStatus::WouldBlock
                    | MmsPumpStatus::EndOfStream => {}
                    other @ MmsPumpStatus::Event(_) => panic!("unexpected peer event: {other:?}"),
                }
                if releasing {
                    server.shutdown_write().unwrap();
                }
            }
            assert!(completed);
        }
        assert_eq!(
            client.state(),
            if refuse {
                MmsClientState::Ready
            } else {
                MmsClientState::Closed
            }
        );
        assert_eq!(stats.drops.get(), usize::from(!refuse));
    }
    assert_eq!(reports.get(), 2);
    assert_eq!(wake.disarms, 2);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fragmented lifecycle checks reports, positive/refused Conclude, recovery and retained ownership"
)]
fn in_flight_reports_precede_conclude_outcome_and_preserve_owned_values() {
    for refuse in [false, true] {
        let (mut client, mut server, stats) = pair();
        client
            .enable_information_reports(InformationReportLimits::default())
            .unwrap();
        for _ in 0..2 {
            server
                .runner_mut()
                .queue_data::<std::io::Error>(REPORT)
                .unwrap();
        }
        client.conclude_and_close(80).unwrap();
        let mut held = Vec::new();
        let mut completed = false;
        let mut releasing = false;
        let mut concluded = false;
        for _ in 0..10000 {
            match client.poll(context(), 1).unwrap() {
                MmsClientEvent::InformationReport(report) => {
                    assert_eq!(client.state(), MmsClientState::Closing);
                    assert!(client.identify(90).is_err());
                    assert!(
                        client
                            .enable_information_reports(InformationReportLimits::default())
                            .is_err()
                    );
                    held.push(report);
                    assert!(held.len() <= 2);
                }
                MmsClientEvent::ConcludeRefused(error) => {
                    assert!(refuse);
                    assert_eq!(error.error_class, ErrorClass { class: 9, value: 1 });
                    completed = true;
                    break;
                }
                MmsClientEvent::Closed => {
                    assert!(!refuse);
                    completed = true;
                    break;
                }
                MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
                other => panic!("unexpected client event: {other:?}"),
            }
            match server.pump(context(), 1).unwrap() {
                MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => {
                    assert!(!concluded);
                    concluded = true;
                    if refuse {
                        server
                            .runner_mut()
                            .reject_conclude::<std::io::Error>(ServiceError {
                                error_class: ErrorClass { class: 9, value: 1 },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            })
                            .unwrap();
                    } else {
                        server
                            .runner_mut()
                            .respond_conclude::<std::io::Error>()
                            .unwrap();
                    }
                }
                MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }) => {
                    assert!(!refuse);
                    server
                        .runner_mut()
                        .respond_release::<std::io::Error>(None)
                        .unwrap();
                    releasing = true;
                }
                MmsPumpStatus::Progress
                | MmsPumpStatus::WouldBlock
                | MmsPumpStatus::EndOfStream => {}
                other @ MmsPumpStatus::Event(_) => panic!("unexpected server event: {other:?}"),
            }
            if releasing {
                server.shutdown_write().unwrap();
            }
        }
        assert!(completed && concluded);
        assert_eq!(held.len(), 2);
        if refuse {
            assert_eq!(client.state(), MmsClientState::Ready);
            assert_eq!(stats.drops.get(), 0);
            assert_eq!(
                client
                    .read(&read(), VariableAccessLimits::default(), 70)
                    .unwrap(),
                1
            );
            let _wire = request(&mut client, &mut server);
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&read_response(
                    1,
                    vec![AccessResult::Success(Data::Boolean(false))],
                ))
                .unwrap();
            assert!(matches!(
                next(&mut client, &mut server).unwrap(),
                MmsClientEvent::Read { invoke_id: 1, .. }
            ));
            // The original report opt-in survives refusal as well.
            server
                .runner_mut()
                .queue_data::<std::io::Error>(REPORT)
                .unwrap();
            assert!(matches!(
                next(&mut client, &mut server).unwrap(),
                MmsClientEvent::InformationReport(_)
            ));
            close(&mut client, &mut server, false);
        }
        assert_eq!(stats.drops.get(), 1);
        for report in held {
            assert_eq!(
                report.as_borrowed().results,
                [AccessResult::Success(Data::Boolean(true))]
            );
        }
    }
}

#[test]
fn conclude_reports_require_opt_in_bounds_and_must_precede_positive_response() {
    for mode in 0..7 {
        let (mut client, mut server, stats) = pair();
        if mode != 0 {
            let mut limits = InformationReportLimits::default();
            if mode == 1 {
                limits.max_pdu_size = REPORT.len() - 1;
            }
            if mode == 2 {
                limits.variables.max_items = 0;
            }
            client.enable_information_reports(limits).unwrap();
        }
        // Direct ACSE close continues to reject reports even when reception is enabled.
        if mode == 6 {
            client.close(80).unwrap();
        } else {
            client.conclude_and_close(80).unwrap();
            // Isolate malformed/late traffic from the in-flight compliant sequence above.
            super::conclude::await_conclude(&mut client, &mut server);
        }
        if mode == 4 {
            server
                .runner_mut()
                .respond_conclude::<std::io::Error>()
                .unwrap();
        }
        let wire = match mode {
            3 => &b"\xa3\x00"[..],
            5 => &b"\xa0\x00"[..],
            _ => REPORT,
        };
        server
            .runner_mut()
            .acse_mut()
            .queue_data::<std::io::Error>(wire)
            .unwrap();
        let mut failed = false;
        for _ in 0..10000 {
            match client.poll(context(), 1) {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(MmsClientEvent::Progress | MmsClientEvent::WouldBlock) => {}
                other => panic!("invalid report accepted: {other:?}"),
            }
            let _status = server.pump(context(), 1).unwrap();
        }
        assert!(failed, "mode={mode}");
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
        let writes = stats.writes.get();
        assert!(matches!(
            client.poll(context(), 90),
            Err(MmsClientError::AlreadyFailed)
        ));
        assert_eq!(writes, stats.writes.get());
    }
}

#[test]
fn report_stream_cannot_extend_conclude_deadline_or_mask_cancellation() {
    for cancel in [false, true] {
        let (mut client, mut server, stats) = pair();
        client
            .enable_information_reports(InformationReportLimits::default())
            .unwrap();
        for _ in 0..3 {
            server
                .runner_mut()
                .queue_data::<std::io::Error>(REPORT)
                .unwrap();
        }
        client.conclude_and_close(20).unwrap();
        let mut count = 0;
        for _ in 0..10000 {
            match client.poll(context(), 19).unwrap() {
                MmsClientEvent::InformationReport(_) => {
                    count += 1;
                    if count == 2 {
                        break;
                    }
                }
                MmsClientEvent::Progress | MmsClientEvent::WouldBlock => {}
                other => panic!("unexpected client event: {other:?}"),
            }
            match server.pump(context(), 19).unwrap() {
                MmsPumpStatus::Event(MmsEvent::ConcludeRequested)
                | MmsPumpStatus::Progress
                | MmsPumpStatus::WouldBlock => {}
                other => panic!("unexpected server event: {other:?}"),
            }
        }
        assert_eq!(count, 2);
        assert!(client.conclude_and_close(100).is_err());
        let token = CancellationToken::default();
        let result = if cancel {
            token.cancel();
            client.poll(OperationContext::new(100, &Clock, &token), 19)
        } else {
            client.poll(context(), 20)
        };
        if cancel {
            assert!(
                matches!(
                    result,
                    Err(MmsClientError::Stopped(OperationStop::Cancelled))
                ),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(
                    result,
                    Err(MmsClientError::Close(ClientCloseError::Stopped(
                        OperationStop::DeadlineElapsed
                    )))
                ),
                "{result:?}"
            );
        }
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
    }
}
