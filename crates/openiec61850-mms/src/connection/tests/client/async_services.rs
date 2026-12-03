//! Fragmented original-source asynchronous BRCB and explicit SGCB workflows.
use super::async_compound::{drive, report, send};
use super::*;
use crate::{
    BitString,
    client::rcb::{ReportOptions, TriggerOptions},
    ied::{
        IedClient,
        blocking::IedError,
        brcb::BrcbReference,
        reports::UrcbSubscriptionConfig,
        settings::{SettingGroupCommand as Command, SettingGroupReference},
    },
    variable_access::information_report::InformationReportLimits,
};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};
pub(super) fn config() -> UrcbSubscriptionConfig {
    UrcbSubscriptionConfig {
        data_set: "LD/LLN0$events".into(),
        report_id: "events".into(),
        optional_fields: ReportOptions::from_wire([0x40, 0]).unwrap(),
        trigger_options: TriggerOptions::from_wire(0x44).unwrap(),
        buffer_time_ms: 0,
        integrity_period_ms: 0,
    }
}
fn ack(server: &mut MmsConnection<Pipe>, request: &[u8]) {
    let (id, write) = decode_write_request(request).unwrap();
    assert_eq!(write.values.len(), 1);
    let mut out = Vec::new();
    encode_write_response(id, &[WriteResult::Success], &mut out);
    send(server, &out);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep fresh/resume activation and original-token release checks in one ordered scenario"
)]
fn async_brcb_fresh_resume_and_release_preserve_original_session_and_reports() {
    for resume in [false, true] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let reference = BrcbReference::new("LD", "LLN0", "events").unwrap();
        let reports = std::cell::Cell::new(0);
        let (mut reads, mut writes) = (0, 0);
        let mut session = {
            let mut adapter = client.asynchronous(&mut wake);
            adapter
                .on_report(InformationReportLimits::default(), |_| {
                    reports.set(reports.get() + 1);
                })
                .unwrap();
            drive(
                adapter.brcb_subscription(
                    &reference,
                    config(),
                    Some(-1),
                    resume.then_some([7; 8]),
                    context(),
                ),
                &mut server,
                |server, request| {
                    if let Ok((id, _)) = decode_read_request(&request) {
                        let values = [
                            Data::Boolean(false),
                            Data::VisibleString(b"LD/LLN0$events"),
                            Data::VisibleString(b"events"),
                            Data::BitString(BitString {
                                unused_bits: 6,
                                bytes: &[0x40, 0],
                            }),
                            Data::BitString(BitString {
                                unused_bits: 2,
                                bytes: &[0x44],
                            }),
                            Data::Unsigned(0),
                            Data::Unsigned(0),
                        ];
                        let value = values[reads].clone();
                        reads += 1;
                        let mut out = Vec::new();
                        encode_read_response(
                            id,
                            &crate::variable_access::ReadResponse {
                                results: vec![AccessResult::Success(value)],
                            },
                            &mut out,
                        )
                        .unwrap();
                        send(server, &out);
                    } else {
                        writes += 1;
                        if writes == 1 {
                            send(server, &report());
                        }
                        ack(server, &request);
                    }
                },
            )
            .unwrap()
        };
        assert_eq!(reads, if resume { 7 } else { 1 });
        assert_eq!(writes, if resume { 3 } else { 8 });
        assert_eq!(reports.get(), 1);
        assert!(session.active());
        assert_eq!(session.report_id(), "events");
        // A different association must not consume the original token or register transport work.
        let (other, _, _) = pair();
        let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
        let mut other_wake = TestIedWake::default();
        {
            let mut adapter = other.asynchronous(&mut other_wake);
            let mut future = Box::pin(adapter.release_brcb(&mut session, context()));
            assert!(matches!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(_))
            ));
        }
        assert!(session.active());
        assert_eq!(other_wake.arms, 0);
        let mut releases = 0;
        {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.release_brcb(&mut session, context()),
                &mut server,
                |server, request| {
                    releases += 1;
                    ack(server, &request);
                },
            )
            .unwrap();
        }
        assert_eq!(releases, 2);
        assert!(!session.active());
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
        assert_eq!(wake.disarms, 2);
    }
}
#[test]
fn async_sgcb_status_and_explicit_commands_keep_field_access_results() {
    for denied in [false, true] {
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut wake = TestIedWake::default();
        let reference = SettingGroupReference::parse("LD/LLN0.SGCB").unwrap();
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.read_setting_group(&reference, true, context()),
                &mut server,
                |server, request| {
                    let (id, read) = decode_read_request(&request).unwrap();
                    let VariableAccess::ListOfVariables(fields) = read.variables else {
                        panic!();
                    };
                    assert_eq!(fields.len(), 6);
                    let mut fields = vec![
                        AccessResult::Success(Data::Unsigned(2)),
                        AccessResult::Success(Data::Unsigned(1)),
                        AccessResult::Success(Data::Unsigned(0)),
                        AccessResult::Success(Data::Boolean(false)),
                        AccessResult::Success(Data::UtcTime(&[0; 8])),
                        AccessResult::Success(Data::Unsigned(60)),
                    ];
                    if denied {
                        fields[2] = AccessResult::Failure(3);
                    }
                    let mut out = Vec::new();
                    encode_read_response(
                        id,
                        &crate::variable_access::ReadResponse { results: fields },
                        &mut out,
                    )
                    .unwrap();
                    send(server, &out);
                },
            )
        };
        if denied {
            assert!(matches!(result, Err(IedError::Access(3))));
        } else {
            assert_eq!(result.unwrap().reservation_seconds, Some(60));
        }
        for command in [
            Command::Activate(1),
            Command::SelectEdit(2),
            Command::ConfirmEdit,
            Command::CancelEdit,
        ] {
            let result = {
                let mut adapter = client.asynchronous(&mut wake);
                drive(
                    adapter.command_setting_group(&reference, command, context()),
                    &mut server,
                    |server, request| {
                        let (id, write) = decode_write_request(&request).unwrap();
                        let expected = match command {
                            Command::Activate(_) => Data::Unsigned(1),
                            Command::SelectEdit(_) => Data::Unsigned(2),
                            Command::ConfirmEdit => Data::Boolean(true),
                            Command::CancelEdit => Data::Unsigned(0),
                        };
                        assert_eq!(write.values, [expected]);
                        let mut out = Vec::new();
                        encode_write_response(
                            id,
                            &[if denied {
                                WriteResult::Failure(3)
                            } else {
                                WriteResult::Success
                            }],
                            &mut out,
                        );
                        send(server, &out);
                    },
                )
            };
            if denied {
                assert!(matches!(result, Err(IedError::Access(3))));
            } else {
                result.unwrap();
            }
        }
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(wake.disarms, 5);
    }
}
#[test]
fn async_service_refused_admission_and_pending_drop_have_no_replay() {
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let reference = SettingGroupReference::parse("LD/LLN0.SGCB").unwrap();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future =
            Box::pin(adapter.command_setting_group(&reference, Command::Activate(0), context()));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(wake.arms, 0);
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future =
            Box::pin(adapter.command_setting_group(&reference, Command::Activate(1), context()));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn async_brcb_resume_mismatch_precedes_mutation_and_preserves_association() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let reference = BrcbReference::new("LD", "LLN0", "events").unwrap();
    let mut reads = 0;
    let result = {
        let mut adapter = client.asynchronous(&mut wake);
        adapter
            .on_report(InformationReportLimits::default(), |_| {})
            .unwrap();
        drive(
            adapter.brcb_subscription(&reference, config(), Some(-1), Some([7; 8]), context()),
            &mut server,
            |server, request| {
                let (id, _) = decode_read_request(&request).expect("no writes before resume check");
                reads += 1;
                let value = if reads == 1 {
                    Data::Boolean(false)
                } else {
                    Data::VisibleString(b"LD/other")
                };
                let mut out = Vec::new();
                encode_read_response(
                    id,
                    &crate::variable_access::ReadResponse {
                        results: vec![AccessResult::Success(value)],
                    },
                    &mut out,
                )
                .unwrap();
                send(server, &out);
            },
        )
    };
    assert!(result.is_err());
    assert_eq!(reads, 2);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn async_brcb_missing_handler_and_unpolled_future_preserve_admission() {
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let reference = BrcbReference::new("LD", "LLN0", "events").unwrap();
    let writes = stats.writes.get();
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future =
            Box::pin(adapter.brcb_subscription(&reference, config(), None, None, context()));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(wake.arms, 0);
    {
        let mut adapter = client.asynchronous(&mut wake);
        adapter
            .on_report(InformationReportLimits::default(), |_| {})
            .unwrap();
        drop(adapter.brcb_subscription(&reference, config(), None, None, context()));
    }
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(client.state(), MmsClientState::Ready);
    {
        let mut adapter = client.asynchronous(&mut wake);
        adapter
            .on_report(InformationReportLimits::default(), |_| {})
            .unwrap();
        let mut future =
            Box::pin(adapter.brcb_subscription(&reference, config(), None, None, context()));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn async_brcb_snapshot_waits_for_ack_and_next_report_reuses_baseline_without_gi() {
    use super::brcb_lifecycle::{
        active_snapshot_pair, snapshot_config, snapshot_report, stream_report, write_ack,
    };
    for accepted in [false, true] {
        let (mut client, mut server, stats, mut session) = active_snapshot_pair();
        let mut wake = TestIedWake::default();
        let unrelated = std::cell::Cell::new(0);
        let result = {
            let mut adapter = client.asynchronous(&mut wake);
            adapter
                .on_report(InformationReportLimits::default(), |_| {
                    unrelated.set(unrelated.get() + 1);
                })
                .unwrap();
            drive(
                adapter.brcb_snapshot(&mut session, snapshot_config(), context()),
                &mut server,
                |server, request| {
                    let (id, request) = decode_write_request(&request).unwrap();
                    assert_eq!(request.values, [Data::Boolean(true)]);
                    send(server, &report());
                    snapshot_report(server); // Valid complete GI precedes acknowledgement on wire.
                    write_ack(
                        server,
                        id,
                        if accepted {
                            WriteResult::Success
                        } else {
                            WriteResult::Failure(3)
                        },
                    );
                },
            )
        };
        assert!(!session.active());
        assert_eq!(unrelated.get(), 1);
        if !accepted {
            assert!(matches!(result, Err(IedError::Access(3))));
            assert_eq!(stats.drops.get(), 1);
            continue;
        }
        let (mut renewed, update) = result.unwrap();
        assert!(renewed.active());
        assert!(update.resynchronized);
        assert_eq!(update.report.sequence, Some(0));
        let writes = stats.writes.get();
        stream_report(&mut server, 1, false, false);
        let (renewed, update) = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.next_brcb_report(&mut renewed, context()),
                &mut server,
                |_, _| panic!("continuous report must not queue GI"),
            )
        }
        .unwrap();
        assert!(renewed.active());
        assert_eq!(update.report.sequence, Some(1));
        assert!(!update.resynchronized);
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 0);
        assert_eq!(wake.disarms, 2);
    }
}

#[test]
fn async_brcb_snapshot_drop_and_invalid_admission_preserve_original_contract() {
    use super::brcb_lifecycle::{active_snapshot_pair, snapshot_config};
    let (mut client, _server, stats, mut session) = active_snapshot_pair();
    let mut wake = TestIedWake::default();
    let writes = stats.writes.get();
    {
        let mut adapter = client.asynchronous(&mut wake);
        drop(adapter.brcb_snapshot(&mut session, snapshot_config(), context()));
    }
    assert!(session.active());
    assert_eq!(stats.writes.get(), writes);
    {
        let mut config = snapshot_config();
        config.data_set = "LD/wrong".into();
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.brcb_snapshot(&mut session, config, context()));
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
        let mut future =
            Box::pin(adapter.brcb_snapshot(&mut session, snapshot_config(), context()));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert!(!session.active());
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}
