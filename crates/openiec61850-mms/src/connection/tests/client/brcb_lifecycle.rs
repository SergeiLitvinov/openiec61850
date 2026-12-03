//! Original fragmented compound BRCB wire tests, not normative acceptance.
use super::*;
use crate::client::rcb::{ReportOptions, TriggerOptions};
use crate::ied::{
    IedClient,
    blocking::IedError,
    brcb::{
        BrcbLifecycleContinuation, BrcbLifecycleEvent as Event, BrcbLifecycleResult as Outcome,
        BrcbReference,
    },
    reports::UrcbSubscriptionConfig,
};
type Lifecycle = BrcbLifecycleContinuation<std::io::Error>;
type ReportPoll = crate::ied::brcb::BrcbSnapshotContinuation<std::io::Error>;
fn report_wire(
    operation: &mut ReportPoll,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> u32 {
    use crate::ied::brcb::BrcbSnapshotEvent as Report;
    for _ in 0..10000 {
        assert!(matches!(
            operation.poll(client, context(), 1).unwrap(),
            Report::Progress | Report::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            let (id, request) = decode_write_request(&wire).unwrap();
            assert_eq!(request.values, [Data::Boolean(true)]);
            return id;
        }
    }
    panic!("GI missing");
}
fn report_done(
    operation: &mut ReportPoll,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> (
    crate::ied::brcb::BrcbSession,
    crate::ied::report_monitor::ReportUpdate,
) {
    use crate::ied::brcb::BrcbSnapshotEvent as Report;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match operation.poll(client, context(), 1).unwrap() {
            Report::Complete { session, update } => return (session, update),
            Report::Progress | Report::WouldBlock => {}
            Report::InformationReport(_) => panic!("unrelated report"),
        }
    }
    panic!("report completion missing");
}
#[test]
fn borrowed_report_handler_checks_identity_and_preserves_ready_update_without_io() {
    let (mut client, mut server, counters, mut session) = active_snapshot_pair();
    let (other, _, _) = pair();
    let other = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(session.report_handler(&other).is_err());
    let mut snapshot = session
        .begin_snapshot(&mut client, snapshot_config(), 70)
        .unwrap();
    assert!(session.report_handler(&client).is_err());
    let id = report_wire(&mut snapshot, &mut client, &mut server);
    write_ack(&mut server, id, WriteResult::Success);
    snapshot_report(&mut server);
    let (mut session, _) = report_done(&mut snapshot, &mut client, &mut server);
    {
        let mut handler = session.report_handler(&client).unwrap();
        stream_report(&mut server, 1, false, false);
        let mut captured = false;
        for _ in 0..10000 {
            server.pump(context(), 1).unwrap();
            if let crate::client::MmsClientEvent::InformationReport(report) =
                client.poll(context(), 1).unwrap()
            {
                assert!(handler(&report));
                captured = true;
                break;
            }
        }
        assert!(captured);
    }
    let writes = counters.writes.get();
    let mut next = session.begin_next_report(&mut client, 70).unwrap();
    assert_eq!(next.initial_invoke_id(), 0);
    let crate::ied::brcb::BrcbSnapshotEvent::Complete { session, update } =
        next.poll(&mut client, context(), 1).unwrap()
    else {
        panic!("captured report should need no I/O");
    };
    assert!(session.active());
    assert!(!update.resynchronized);
    assert_eq!(update.report.sequence, Some(1));
    assert_eq!(counters.writes.get(), writes);
}

#[test]
fn next_report_preserves_baseline_and_recovers_sequence_gap_or_overflow_under_one_deadline() {
    for overflow in [false, true] {
        let (mut client, mut server, counters, mut session) = active_snapshot_pair();
        let mut snapshot = session
            .begin_snapshot(&mut client, snapshot_config(), 70)
            .unwrap();
        let id = report_wire(&mut snapshot, &mut client, &mut server);
        write_ack(&mut server, id, WriteResult::Success);
        snapshot_report(&mut server);
        let (mut session, update) = report_done(&mut snapshot, &mut client, &mut server);
        assert!(update.resynchronized);
        assert_eq!(session.last_entry_id(), Some([1; 8]));
        let writes = counters.writes.get();
        let mut next = session.begin_next_report(&mut client, 70).unwrap();
        assert_eq!(next.initial_invoke_id(), 0);
        assert_eq!(counters.writes.get(), writes);
        stream_report(&mut server, 1, false, false);
        let (mut session, update) = report_done(&mut next, &mut client, &mut server);
        assert!(!update.resynchronized);
        assert_eq!(update.report.sequence, Some(1));
        let mut next = session.begin_next_report(&mut client, 70).unwrap();
        stream_report(&mut server, if overflow { 2 } else { 3 }, false, overflow);
        let id = report_wire(&mut next, &mut client, &mut server);
        assert_eq!(next.initial_invoke_id(), 0); // late recovery cannot change original ID
        stream_report(&mut server, 4, true, false);
        write_ack(&mut server, id, WriteResult::Success);
        let (mut session, update) = report_done(&mut next, &mut client, &mut server);
        assert!(update.resynchronized);
        assert_eq!(update.report.sequence, Some(4));
        assert_eq!(counters.drops.get(), 0);
        let mut next = session.begin_next_report(&mut client, 70).unwrap();
        assert!(next.poll(&mut client, context(), 71).is_err());
        assert_eq!(counters.drops.get(), 1);
    }
}

#[test]
fn restored_baseline_requires_new_client_and_exact_acknowledged_resume_metadata() {
    use crate::client::rcb::UrcbValue as Value;
    let (mut previous, mut old_server, _, mut old_session) = active_snapshot_pair();
    let mut snapshot = old_session
        .begin_snapshot(&mut previous, snapshot_config(), 70)
        .unwrap();
    let id = report_wire(&mut snapshot, &mut previous, &mut old_server);
    write_ack(&mut old_server, id, WriteResult::Success);
    snapshot_report(&mut old_server);
    let (_, saved) = report_done(&mut snapshot, &mut previous, &mut old_server);
    previous.disconnect();
    // The application explicitly selects/reconciles a fresh peer/association. No replay.
    let (mut mms, mut server, counters) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let reference = BrcbReference::new("LD", "LLN0", "Events01").unwrap();
    let config = config().managed(true);
    let values = [
        Value::DataSet(config.data_set.clone()),
        Value::ReportId(config.report_id.clone()),
        Value::OptionalFields(config.optional_fields),
        Value::TriggerOptions(config.trigger_options),
        Value::BufferTime(config.buffer_time_ms),
        Value::IntegrityPeriod(config.integrity_period_ms),
    ];
    let mut setup = client
        .begin_brcb_subscription(&reference, config, None, Some([1; 8]), 70)
        .unwrap();
    let wire = take(&mut setup, &mut client, &mut server);
    let (id, _) = decode_read_request(&wire).unwrap();
    send(
        &mut server,
        &read_response(id, vec![AccessResult::Success(Data::Boolean(false))]),
    );
    for value in values {
        let wire = take(&mut setup, &mut client, &mut server);
        let (id, _) = decode_read_request(&wire).unwrap();
        send(
            &mut server,
            &read_response(id, vec![AccessResult::Success(value.as_write().unwrap())]),
        );
    }
    for _ in 0..2 {
        let wire = take(&mut setup, &mut client, &mut server);
        let (id, _) = decode_write_request(&wire).unwrap();
        write_ack(&mut server, id, WriteResult::Success);
    }
    let Outcome::Activated(mut session) = finish(&mut setup, &mut client, &mut server).unwrap()
    else {
        panic!("resume");
    };
    let writes = counters.writes.get();
    assert!(
        session
            .restore_report_baseline(&mut previous, snapshot_config(), &saved.report)
            .is_err()
    );
    let mut wrong = saved.report.clone();
    wrong.entry_id = Some([9; 8]);
    assert!(
        session
            .restore_report_baseline(&mut client, snapshot_config(), &wrong)
            .is_err()
    );
    wrong = saved.report.clone();
    wrong.buffer_overflow = Some(true);
    assert!(
        session
            .restore_report_baseline(&mut client, snapshot_config(), &wrong)
            .is_err()
    );
    assert!(session.active());
    assert_eq!(
        session
            .restore_report_baseline(&mut client, snapshot_config(), &saved.report)
            .unwrap(),
        [1; 8]
    );
    assert_eq!(counters.writes.get(), writes);
    assert!(
        session
            .restore_report_baseline(&mut client, snapshot_config(), &saved.report)
            .is_err()
    );
    let mut next = session.begin_next_report(&mut client, 70).unwrap();
    assert_eq!(next.initial_invoke_id(), 0);
    stream_report(&mut server, 1, false, false);
    let (_, update) = report_done(&mut next, &mut client, &mut server);
    assert!(!update.resynchronized);
    assert_eq!(update.report.sequence, Some(1));
    assert_eq!(counters.drops.get(), 0);
}
pub(super) fn active_snapshot_pair() -> (
    IedClient<Pipe>,
    MmsConnection<Pipe>,
    Rc<Stats>,
    crate::ied::brcb::BrcbSession,
) {
    let (mut mms, mut server, counters) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let reference = BrcbReference::new("LD", "LLN0", "Events01").unwrap();
    let mut setup = client
        .begin_brcb_subscription(&reference, config().managed(true), None, None, 70)
        .unwrap();
    let wire = take(&mut setup, &mut client, &mut server);
    let (id, _) = decode_read_request(&wire).unwrap();
    send(
        &mut server,
        &read_response(id, vec![AccessResult::Success(Data::Boolean(false))]),
    );
    for _ in 0..7 {
        let wire = take(&mut setup, &mut client, &mut server);
        let (id, _) = decode_write_request(&wire).unwrap();
        write_ack(&mut server, id, WriteResult::Success);
    }
    let Outcome::Activated(session) = finish(&mut setup, &mut client, &mut server).unwrap() else {
        panic!("activation");
    };
    (client, server, counters, session)
}
pub(super) fn snapshot_config() -> crate::ied::report_monitor::ReportMonitorConfig {
    crate::ied::report_monitor::ReportMonitorConfig {
        report_id: "events".into(),
        data_set: "LD/LLN0$events".into(),
        class: crate::ied::report_data::ReportClass::Buffered,
        members: 2,
        max_segments: 8,
        max_bytes: 4096,
        max_recoveries: 2,
    }
}
pub(super) fn snapshot_report(server: &mut MmsConnection<Pipe>) {
    stream_report(server, 0, true, false);
}
pub(super) fn stream_report(
    server: &mut MmsConnection<Pipe>,
    sequence: u16,
    gi: bool,
    overflow: bool,
) {
    use crate::variable_access::information_report::{
        InformationReport, InformationReportLimits, encode_information_report,
    };
    let reason = [if gi { 4 } else { 0x40 }];
    let values = vec![
        Data::VisibleString(b"events"),
        Data::BitString(crate::BitString {
            unused_bits: 6,
            bytes: &[0x5b, 0x80],
        }),
        Data::Unsigned(u64::from(sequence)),
        Data::VisibleString(b"LD/LLN0$events"),
        Data::Boolean(overflow),
        Data::OctetString(&[1; 8]),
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
    let mut bytes = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: values.into_iter().map(AccessResult::Success).collect(),
        },
        InformationReportLimits::default(),
        &mut bytes,
    )
    .unwrap();
    send(server, &bytes);
}
#[test]
fn snapshot_early_gi_waits_for_ack_then_returns_original_ownership_or_refuses_publication() {
    use crate::ied::brcb::BrcbSnapshotEvent as Snapshot;
    for accepted in [true, false] {
        let (mut client, mut server, counters, mut session) = active_snapshot_pair();
        let writes = counters.writes.get();
        let mut snapshot = session
            .begin_snapshot(&mut client, snapshot_config(), 70)
            .unwrap();
        assert!(!session.active());
        assert_eq!(counters.writes.get(), writes);
        assert_eq!(snapshot.initial_invoke_id(), 9);
        let mut request = None;
        for _ in 0..10000 {
            assert!(matches!(
                snapshot.poll(&mut client, context(), 1).unwrap(),
                Snapshot::Progress | Snapshot::WouldBlock
            ));
            if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
                request = Some(wire);
                break;
            }
        }
        let wire = request.unwrap();
        let (id, request) = decode_write_request(&wire).unwrap();
        assert_eq!(request.values, [Data::Boolean(true)]);
        snapshot_report(&mut server);
        for _ in 0..2000 {
            server.pump(context(), 1).unwrap();
            assert!(matches!(
                snapshot.poll(&mut client, context(), 1).unwrap(),
                Snapshot::Progress | Snapshot::WouldBlock
            ));
        }
        write_ack(
            &mut server,
            id,
            if accepted {
                WriteResult::Success
            } else {
                WriteResult::Failure(3)
            },
        );
        let mut completed = false;
        for _ in 0..10000 {
            server.pump(context(), 1).unwrap();
            match snapshot.poll(&mut client, context(), 1) {
                Ok(Snapshot::Complete {
                    mut session,
                    update,
                }) => {
                    assert!(accepted);
                    assert!(update.resynchronized);
                    assert_eq!(update.report.members.len(), 2);
                    assert_eq!(update.report.entry_id, Some([1; 8]));
                    assert_eq!(counters.drops.get(), 0);
                    let (other, _, other_counters) = pair();
                    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
                    assert!(
                        session
                            .begin_snapshot(&mut other, snapshot_config(), 70)
                            .is_err()
                    );
                    assert!(session.active());
                    assert_eq!(other_counters.drops.get(), 0);
                    let mut next = session
                        .begin_snapshot(&mut client, snapshot_config(), 70)
                        .unwrap();
                    assert!(next.poll(&mut client, context(), 71).is_err());
                    assert_eq!(counters.drops.get(), 1);
                    completed = true;
                    break;
                }
                Err(IedError::Access(3)) => {
                    assert!(!accepted);
                    assert_eq!(counters.drops.get(), 1);
                    completed = true;
                    break;
                }
                Ok(Snapshot::Progress | Snapshot::WouldBlock) => {}
                _ => panic!("snapshot outcome"),
            }
        }
        assert!(completed);
        assert!(snapshot.poll(&mut client, context(), 1).is_err());
        snapshot.abandon(&mut client).unwrap();
        assert_eq!(counters.drops.get(), 1);
    }
}
fn config() -> UrcbSubscriptionConfig {
    UrcbSubscriptionConfig {
        data_set: "LD/LLN0$events".into(),
        report_id: "events".into(),
        optional_fields: ReportOptions::from_wire([0x40, 0]).unwrap(),
        trigger_options: TriggerOptions::from_wire(0x44).unwrap(),
        buffer_time_ms: 0,
        integrity_period_ms: 0,
    }
}
fn take(
    q: &mut Lifecycle,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            q.poll(client, context(), 1).unwrap(),
            Event::Progress | Event::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            return data;
        }
    }
    panic!("BRCB request");
}
fn send(server: &mut MmsConnection<Pipe>, bytes: &[u8]) {
    server
        .runner_mut()
        .queue_data::<std::io::Error>(bytes)
        .unwrap();
}
pub(super) fn write_ack(server: &mut MmsConnection<Pipe>, id: u32, result: WriteResult) {
    let mut bytes = Vec::new();
    crate::variable_access::encode_write_response(id, &[result], &mut bytes);
    send(server, &bytes);
}
fn finish(
    q: &mut Lifecycle,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<Outcome, IedError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match q.poll(client, context(), 1)? {
            Event::Complete(result) => return Ok(result),
            Event::Progress | Event::WouldBlock => {}
            Event::InformationReport(_) => panic!("report"),
        }
    }
    panic!("BRCB completion");
}
#[test]
fn lifecycle_orders_explicit_reservation_config_enable_and_release_without_replay() {
    let (mut mms, mut server, stats) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let reference = BrcbReference::new("LD", "LLN0", "Events01").unwrap();
    let writes = stats.writes.get();
    let mut q = client
        .begin_brcb_subscription(&reference, config(), Some(60), None, 70)
        .unwrap();
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(q.initial_invoke_id(), 1);
    let wire = take(&mut q, &mut client, &mut server);
    let (id, _) = decode_read_request(&wire).unwrap();
    send(
        &mut server,
        &read_response(id, vec![AccessResult::Success(Data::Boolean(false))]),
    );
    for (index, field) in [
        "ResvTms", "DatSet", "RptID", "OptFlds", "TrgOps", "BufTm", "IntgPd", "RptEna",
    ]
    .into_iter()
    .enumerate()
    {
        let wire = take(&mut q, &mut client, &mut server);
        let (id, request) = decode_write_request(&wire).unwrap();
        assert_eq!(id as usize, index + 2);
        let item = format!("LLN0$BR$Events01${field}");
        assert_eq!(
            request.variables,
            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item.as_bytes()
            }])
        );
        if index == 0 {
            assert_eq!(request.values, [Data::Integer(60)]);
        }
        if index == 7 {
            assert_eq!(request.values, [Data::Boolean(true)]);
        }
        write_ack(&mut server, id, WriteResult::Success);
    }
    let Outcome::Activated(mut session) = finish(&mut q, &mut client, &mut server).unwrap() else {
        panic!("activation");
    };
    assert!(session.active());
    assert_eq!(session.report_id(), "events");
    assert!(q.poll(&mut client, context(), 1).is_err());
    let (other, _, other_stats) = pair();
    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(session.begin_release(&mut other, 70).is_err());
    assert!(session.active());
    assert_eq!(other_stats.drops.get(), 0);
    let mut release = session.begin_release(&mut client, 70).unwrap();
    assert!(!session.active());
    for (field, value) in [
        ("RptEna", Data::Boolean(false)),
        ("ResvTms", Data::Integer(0)),
    ] {
        let wire = take(&mut release, &mut client, &mut server);
        let (id, request) = decode_write_request(&wire).unwrap();
        let item = format!("LLN0$BR$Events01${field}");
        assert_eq!(
            request.variables,
            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item.as_bytes()
            }])
        );
        assert_eq!(request.values, [value]);
        write_ack(&mut server, id, WriteResult::Success);
    }
    assert!(matches!(
        finish(&mut release, &mut client, &mut server).unwrap(),
        Outcome::Released
    ));
    release.abandon(&mut client).unwrap();
    assert_eq!(stats.drops.get(), 0);
}
#[test]
fn lifecycle_preflight_mismatch_preserves_client_but_mutation_failure_disposes_it() {
    for mutate in [false, true] {
        let (mut mms, mut server, stats) = pair();
        mms.enable_information_reports(
            crate::variable_access::information_report::InformationReportLimits::default(),
        )
        .unwrap();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let reference = BrcbReference::new("LD", "LLN0", "Events01").unwrap();
        let mut q = client
            .begin_brcb_subscription(&reference, config(), Some(60), None, 70)
            .unwrap();
        take(&mut q, &mut client, &mut server);
        send(
            &mut server,
            &read_response(1, vec![AccessResult::Success(Data::Boolean(!mutate))]),
        );
        if mutate {
            take(&mut q, &mut client, &mut server);
            write_ack(&mut server, 2, WriteResult::Failure(3));
        }
        assert!(finish(&mut q, &mut client, &mut server).is_err());
        assert_eq!(stats.drops.get(), usize::from(mutate));
        q.abandon(&mut client).unwrap();
        assert_eq!(stats.drops.get(), usize::from(mutate));
    }
}

#[test]
fn lifecycle_original_deadline_cannot_be_extended_after_acknowledged_mutations() {
    let (mut mms, mut server, stats) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let reference = BrcbReference::new("LD", "LLN0", "Events01").unwrap();
    let mut q = client
        .begin_brcb_subscription(&reference, config(), Some(60), None, 70)
        .unwrap();
    take(&mut q, &mut client, &mut server);
    send(
        &mut server,
        &read_response(1, vec![AccessResult::Success(Data::Boolean(false))]),
    );
    take(&mut q, &mut client, &mut server);
    write_ack(&mut server, 2, WriteResult::Success);
    take(&mut q, &mut client, &mut server);
    assert!(q.poll(&mut client, context(), 71).is_err());
    assert_eq!(q.initial_invoke_id(), 1);
    assert_eq!(stats.drops.get(), 1);
    q.abandon(&mut client).unwrap();
    assert_eq!(stats.drops.get(), 1);
}
