//! Original RP mappings, shared URCB phases and async ownership boundaries.
use super::*;
use super::{
    async_compound::{drive, report, send},
    async_services::config,
};
use crate::{
    client::rcb::UrcbReference, ied::IedClient,
    variable_access::information_report::InformationReportLimits,
};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Ordered RP setup/GI/release and failure-before/after-reservation matrix"
)]
fn async_urcb_shared_phases_and_original_lease_match_rp_wire_contract() {
    for case in 0..4 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let reference = UrcbReference::new("LD", "LLN0", "events").unwrap();
        let reports = std::cell::Cell::new(0);
        let (mut reads, mut writes) = (0, 0);
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            adapter
                .on_report(InformationReportLimits::default(), |_| {
                    reports.set(reports.get() + 1);
                })
                .unwrap();
            drive(
                adapter.urcb_subscription(&reference, config(), context()),
                &mut server,
                |server, request| {
                    if let Ok((id, request)) = decode_read_request(&request) {
                        let field = if reads == 0 {
                            b"LLN0$RP$events$RptEna".as_slice()
                        } else {
                            b"LLN0$RP$events$Resv".as_slice()
                        };
                        assert_eq!(
                            request.variables,
                            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                                domain_id: b"LD",
                                item_id: field
                            }])
                        );
                        reads += 1;
                        let busy = (case == 1 && reads == 1) || (case == 2 && reads == 2);
                        send(
                            server,
                            &read_response(id, vec![AccessResult::Success(Data::Boolean(busy))]),
                        );
                    } else {
                        let (id, request) = decode_write_request(&request).unwrap();
                        let suffix = [
                            "Resv", "DatSet", "RptID", "OptFlds", "TrgOps", "BufTm", "IntgPd",
                            "RptEna",
                        ][writes];
                        let item = format!("LLN0$RP$events${suffix}");
                        assert_eq!(
                            request.variables,
                            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                                domain_id: b"LD",
                                item_id: item.as_bytes()
                            }])
                        );
                        if writes == 0 {
                            assert_eq!(request.values, [Data::Boolean(true)]);
                            send(server, &report());
                        }
                        writes += 1;
                        let mut out = Vec::new();
                        encode_write_response(
                            id,
                            &[if case == 3 {
                                WriteResult::Failure(3)
                            } else {
                                WriteResult::Success
                            }],
                            &mut out,
                        );
                        send(server, &out);
                    }
                },
            )
        };
        if case != 0 {
            assert!(result.is_err());
            assert_eq!(writes, usize::from(case == 3));
            assert_eq!(stats.drops.get(), usize::from(case == 3));
            assert_eq!(
                client.state(),
                if case == 3 {
                    MmsClientState::Disconnected
                } else {
                    MmsClientState::Ready
                }
            );
            continue;
        }
        let mut session = result.unwrap();
        assert_eq!((reads, writes, reports.get()), (2, 8, 1));
        assert!(session.active());
        assert_eq!(session.report_id(), "events");
        let (other, _, _) = pair();
        let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
        assert!(session.begin_release(&mut other, 100).is_err());
        assert!(session.active());
        let renewed = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.urcb_general_interrogation(&mut session, context()),
                &mut server,
                |server, request| {
                    let (id, request) = decode_write_request(&request).unwrap();
                    assert_eq!(request.values, [Data::Boolean(true)]);
                    let mut out = Vec::new();
                    encode_write_response(id, &[WriteResult::Success], &mut out);
                    send(server, &out);
                },
            )
            .unwrap()
        };
        assert!(!session.active());
        session = renewed;
        let mut released = 0;
        {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.release_urcb(&mut session, context()),
                &mut server,
                |server, request| {
                    let (id, request) = decode_write_request(&request).unwrap();
                    assert_eq!(request.values, [Data::Boolean(false)]);
                    released += 1;
                    let mut out = Vec::new();
                    encode_write_response(id, &[WriteResult::Success], &mut out);
                    send(server, &out);
                },
            )
            .unwrap();
        }
        assert_eq!(released, 2);
        assert!(!session.active());
        assert_eq!(wake.disarms, 3);
        assert_eq!(stats.drops.get(), 0);
        assert_eq!(client.state(), MmsClientState::Ready);
    }
}

#[test]
fn async_urcb_invalid_unpolled_and_pending_drop_preserve_admission_boundaries() {
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let reference = UrcbReference::new("LD", "LLN0", "events").unwrap();
    let writes = stats.writes.get();
    {
        let mut adapter = client.asynchronous(&mut wake);
        adapter
            .on_report(InformationReportLimits::default(), |_| {})
            .unwrap();
        drop(adapter.urcb_subscription(&reference, config(), context()));
        let mut invalid = config();
        invalid.report_id.clear();
        let mut future = Box::pin(adapter.urcb_subscription(&reference, invalid, context()));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(wake.arms, 0);
    {
        let mut adapter = client.asynchronous(&mut wake);
        adapter
            .on_report(InformationReportLimits::default(), |_| {})
            .unwrap();
        let mut future = Box::pin(adapter.urcb_subscription(&reference, config(), context()));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
    assert_eq!(client.state(), MmsClientState::Disconnected);
}

#[test]
fn legacy_urcb_profile_keeps_empty_text_writes_in_shared_owned_lifecycle() {
    use crate::ied::reports::{UrcbLifecycleEvent, UrcbLifecycleResult};
    let (mut mms, mut server, _) = pair();
    mms.enable_information_reports(InformationReportLimits::default())
        .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let reference = UrcbReference::new("LD", "LLN0", "events").unwrap();
    let mut cfg = config();
    cfg.report_id.clear();
    cfg.data_set.clear();
    assert!(
        client
            .begin_urcb_subscription(&reference, cfg.clone(), 100)
            .is_err()
    );
    let mut operation = client
        .begin_urcb_profile(&reference, cfg, 100, true)
        .unwrap();
    let mut empty = 0;
    let mut complete = false;
    for _ in 0..10000 {
        match operation.poll(&mut client, context(), 1).unwrap() {
            UrcbLifecycleEvent::Complete(UrcbLifecycleResult::Active(session)) => {
                assert_eq!(session.report_id(), "");
                complete = true;
                break;
            }
            UrcbLifecycleEvent::WouldBlock | UrcbLifecycleEvent::Progress => {}
            _ => panic!("unexpected legacy event"),
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(request)) = server.pump(context(), 1).unwrap() {
            if let Ok((id, _)) = decode_read_request(&request) {
                send(
                    &mut server,
                    &read_response(id, vec![AccessResult::Success(Data::Boolean(false))]),
                );
            } else {
                let (id, write) = decode_write_request(&request).unwrap();
                if matches!(write.values.as_slice(), [Data::VisibleString(b"")]) {
                    empty += 1;
                }
                let mut out = Vec::new();
                encode_write_response(id, &[WriteResult::Success], &mut out);
                send(&mut server, &out);
            }
        }
    }
    assert!(complete);
    assert_eq!(empty, 2);
    assert_eq!(client.state(), MmsClientState::Ready);
}

fn active() -> (
    crate::ied::IedClient<Pipe>,
    MmsConnection<Pipe>,
    Rc<Stats>,
    crate::ied::reports::UrcbSession,
) {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let reference = UrcbReference::new("LD", "LLN0", "events").unwrap();
    let session = {
        let mut adapter = client.asynchronous(&mut wake);
        adapter
            .on_report(InformationReportLimits::default(), |_| {})
            .unwrap();
        drive(
            adapter.urcb_subscription(&reference, config().managed(false), context()),
            &mut server,
            |server, request| {
                if let Ok((id, _)) = decode_read_request(&request) {
                    send(
                        server,
                        &read_response(id, vec![AccessResult::Success(Data::Boolean(false))]),
                    );
                } else {
                    let (id, _) = decode_write_request(&request).unwrap();
                    let mut out = Vec::new();
                    encode_write_response(id, &[WriteResult::Success], &mut out);
                    send(server, &out);
                }
            },
        )
        .unwrap()
    };
    (client, server, stats, session)
}
fn monitor_config() -> crate::ied::report_monitor::ReportMonitorConfig {
    crate::ied::report_monitor::ReportMonitorConfig {
        report_id: "events".into(),
        data_set: "LD/LLN0$events".into(),
        class: crate::ied::report_data::ReportClass::Unbuffered,
        members: 2,
        max_segments: 8,
        max_bytes: 4096,
        max_recoveries: 2,
    }
}
fn unbuffered_report(server: &mut MmsConnection<Pipe>, seq: u16, gi: bool) {
    use crate::variable_access::information_report::*;
    let reason = [if gi { 4 } else { 0x40 }];
    let fields = vec![
        Data::VisibleString(b"events"),
        Data::BitString(crate::BitString {
            unused_bits: 6,
            bytes: &[0x58, 0x80],
        }),
        Data::Unsigned(u64::from(seq)),
        Data::VisibleString(b"LD/LLN0$events"),
        Data::Unsigned(1),
        Data::BitString(crate::BitString {
            unused_bits: 6,
            bytes: &[0xc0],
        }),
        Data::Boolean(true),
        Data::Boolean(false),
        Data::BitString(crate::BitString {
            unused_bits: 2,
            bytes: &reason,
        }),
        Data::BitString(crate::BitString {
            unused_bits: 2,
            bytes: &reason,
        }),
    ];
    let mut out = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: fields.into_iter().map(AccessResult::Success).collect(),
        },
        InformationReportLimits::default(),
        &mut out,
    )
    .unwrap();
    send(server, &out);
}
#[test]
fn async_urcb_shared_delivery_waits_for_gi_ack_and_uses_eight_bit_wrap() {
    for accepted in [false, true] {
        let (mut client, mut server, stats, mut session) = active();
        let mut wake = TestIedWake::default();
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.urcb_snapshot(&mut session, monitor_config(), context()),
                &mut server,
                |server, request| {
                    let (id, write) = decode_write_request(&request).unwrap();
                    assert_eq!(write.values, [Data::Boolean(true)]);
                    unbuffered_report(server, 255, true);
                    let mut out = Vec::new();
                    encode_write_response(
                        id,
                        &[if accepted {
                            WriteResult::Success
                        } else {
                            WriteResult::Failure(3)
                        }],
                        &mut out,
                    );
                    send(server, &out);
                },
            )
        };
        assert!(!session.active());
        if !accepted {
            assert!(result.is_err());
            assert_eq!(stats.drops.get(), 1);
            continue;
        }
        let (mut renewed, update) = result.unwrap();
        assert!(renewed.active());
        assert!(update.resynchronized);
        assert_eq!(update.report.sequence, Some(255));
        let writes = stats.writes.get();
        unbuffered_report(&mut server, 0, false);
        let (renewed, update) = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.next_urcb_report(&mut renewed, context()),
                &mut server,
                |_, _| panic!("eight-bit wrap must not request GI"),
            )
        }
        .unwrap();
        assert!(renewed.active());
        assert!(!update.resynchronized);
        assert_eq!(update.report.sequence, Some(0));
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 0);
        assert_eq!(wake.disarms, 2);
    }
}
#[test]
fn async_urcb_delivery_wrong_class_and_pending_drop_preserve_original_ownership() {
    let (mut client, _server, stats, mut session) = active();
    let mut wake = TestIedWake::default();
    {
        let mut cfg = monitor_config();
        cfg.class = crate::ied::report_data::ReportClass::Buffered;
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.urcb_snapshot(&mut session, cfg, context()));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert!(session.active());
    assert_eq!(wake.arms, 0);
    {
        let mut adapter = client.asynchronous(&mut wake);
        drop(adapter.urcb_snapshot(&mut session, monitor_config(), context()));
    }
    assert!(session.active());
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.urcb_snapshot(&mut session, monitor_config(), context()));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert!(!session.active());
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}
