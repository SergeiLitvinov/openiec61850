//! Fragmented transport tests for owned whole-query journal polling.
use super::*;
use crate::{
    ied::{
        IedClient,
        blocking::IedError,
        logs::{LogQueryContinuation, LogQueryEvent, LogQueryLimits},
    },
    journal::*,
};
type Query = LogQueryContinuation<std::io::Error>;
mod history;
mod recovery;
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
fn take(q: &mut Query, client: &mut IedClient<Pipe>, server: &mut MmsConnection<Pipe>) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            q.poll(client, context(), 1).unwrap(),
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            return data;
        }
    }
    panic!("journal request");
}
fn respond(server: &mut MmsConnection<Pipe>, id: u32, ids: &[u8], more: bool) {
    respond_with_tag(server, id, ids, more, b"value");
}

fn respond_with_tag(server: &mut MmsConnection<Pipe>, id: u32, ids: &[u8], more: bool, tag: &[u8]) {
    let entries: Vec<_> = ids
        .iter()
        .map(|id| JournalDataEntry {
            entry_id: vec![*id],
            time: vec![0, 0, 0, *id, 0, 1],
            variables: vec![(tag.to_vec(), vec![0x83, 1, 1])],
        })
        .collect();
    let mut encoded = Vec::new();
    encode_read_journal_response(id, &entries, more, JournalLimits::default(), &mut encoded)
        .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
}
fn finish(
    q: &mut Query,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<Vec<JournalEntry>, IedError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match q.poll(client, context(), 1)? {
            LogQueryEvent::Complete(entries) => return Ok(entries),
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock => {}
            LogQueryEvent::InformationReport(_) => panic!("unexpected report"),
        }
    }
    panic!("journal completion");
}
#[test]
fn polling_log_owns_selectors_preserves_direction_identity_and_emits_once() {
    for count in [3, -3] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let writes = stats.writes.get();
        let mut q = {
            let name = b"LLN0$log".to_vec();
            let tag = b"value".to_vec();
            client
                .begin_query_log(
                    JournalQuery {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id: &name,
                        },
                        stop: Some(JournalStop::Entries(count)),
                        variables: &[&tag],
                        ..query()
                    },
                    LogQueryLimits::default(),
                    70,
                )
                .unwrap()
        };
        assert_eq!(stats.writes.get(), writes);
        let (other, _, other_stats) = pair();
        let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
        assert!(q.poll(&mut other, context(), 1).is_err());
        assert!(q.abandon(&mut other).is_err());
        assert_eq!(other_stats.drops.get(), 0);
        let wire = take(&mut q, &mut client, &mut server);
        let (id, decoded) = decode_read_journal_request(&wire, JournalLimits::default()).unwrap();
        assert_eq!(id, 1);
        assert!(matches!(decoded.stop, Some(JournalStop::Entries(n)) if n == count));
        respond(&mut server, 1, &[1, 2], true);
        let wire = take(&mut q, &mut client, &mut server);
        let (id, decoded) = decode_read_journal_request(&wire, JournalLimits::default()).unwrap();
        assert_eq!(id, 2);
        assert_eq!(decoded.name, query().name);
        assert_eq!(decoded.variables, query().variables);
        assert!(matches!(decoded.stop, Some(JournalStop::Entries(n)) if n == count.signum()));
        assert_eq!(decoded.after.unwrap().entry_id, [2]);
        assert_eq!(q.initial_invoke_id(), 1);
        assert_eq!(q.progress().0, 2);
        respond(&mut server, 2, &[3], true);
        let result = finish(&mut q, &mut client, &mut server).unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(
            result[2].variables[0].value,
            crate::runner::OwnedData::Boolean(true)
        );
        assert_eq!(
            q.recovery().outcome,
            crate::ied::logs::LogQueryOutcome::Confirmed
        );
        assert_eq!(q.recovery().accepted_entries, 3);
        assert_eq!(q.recovery().accepted_pages, 2);
        assert!(q.poll(&mut client, context(), 1).is_err());
        q.abandon(&mut client).unwrap();
        assert_eq!(client.state(), MmsClientState::Ready);
    }
}
#[test]
fn polling_log_rejects_aggregate_limits_and_cross_page_cycles_without_partial_result() {
    for case in 0..5 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut limits = LogQueryLimits::default();
        match case {
            0 => limits.max_pages = 1,
            1 => limits.max_entries = 1,
            2 => limits.max_bytes = 1,
            _ => {}
        }
        let request = if case == 4 {
            JournalQuery {
                stop: Some(JournalStop::Entries(1)),
                ..query()
            }
        } else {
            query()
        };
        let mut q = client.begin_query_log(request, limits, 70).unwrap();
        take(&mut q, &mut client, &mut server);
        if case == 3 {
            respond(&mut server, 1, &[1], true);
            take(&mut q, &mut client, &mut server);
            respond(&mut server, 2, &[1], false);
        } else {
            respond(&mut server, 1, &[1, 2], case == 0);
        }
        assert!(matches!(
            finish(&mut q, &mut client, &mut server),
            Err(IedError::Invalid(_))
        ));
        assert_eq!(q.progress().1, 0);
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
    }
}
#[test]
fn polling_log_empty_final_invalid_limits_and_negative_preserve_association() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    for case in 0..3 {
        let mut limits = LogQueryLimits::default();
        match case {
            0 => limits.max_pages = 0,
            1 => limits.max_entries = 0,
            _ => limits.max_bytes = 0,
        }
        assert!(client.begin_query_log(query(), limits, 70).is_err());
    }
    let mut q = client
        .begin_query_log(query(), LogQueryLimits::default(), 70)
        .unwrap();
    assert_eq!(q.initial_invoke_id(), 1);
    take(&mut q, &mut client, &mut server);
    respond(&mut server, 1, &[], false);
    assert_eq!(
        finish(&mut q, &mut client, &mut server).unwrap(),
        [] as [crate::journal::JournalEntry; 0]
    );
    assert!(q.checkpoint(1024).unwrap().is_none());
    let mut q = client
        .begin_query_log(query(), LogQueryLimits::default(), 70)
        .unwrap();
    take(&mut q, &mut client, &mut server);
    let mut bytes = Vec::new();
    crate::error_pdu::encode_reject(
        crate::error_pdu::RejectPdu {
            original_invoke_id: Some(q.initial_invoke_id()),
            reason: crate::error_pdu::RejectReason {
                pdu_type: 1,
                value: 1,
            },
        },
        &mut bytes,
    )
    .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&bytes)
        .unwrap();
    assert!(matches!(
        finish(&mut q, &mut client, &mut server),
        Err(IedError::Negative(_))
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
}
#[test]
fn polling_log_forwards_reports_and_original_deadline_discards_partial_history() {
    let (mut mms, mut server, stats) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut q = client
        .begin_query_log(query(), LogQueryLimits::default(), 70)
        .unwrap();
    take(&mut q, &mut client, &mut server);
    respond(&mut server, 1, &[1], true);
    take(&mut q, &mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01")
        .unwrap();
    let mut reported = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        if matches!(
            q.poll(&mut client, context(), 1).unwrap(),
            LogQueryEvent::InformationReport(_)
        ) {
            reported = true;
            break;
        }
    }
    assert!(reported);
    assert!(q.poll(&mut client, context(), 71).is_err());
    assert_eq!(q.progress().1, 0);
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn polling_log_abandon_and_malformed_empty_continued_page_dispose_transport() {
    for malformed in [false, true] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut q = client
            .begin_query_log(query(), LogQueryLimits::default(), 70)
            .unwrap();
        take(&mut q, &mut client, &mut server);
        if malformed {
            // Independent minimal BER: ReadJournal(empty, moreFollows=true).
            server
                .runner_mut()
                .queue_data::<std::io::Error>(
                    b"\xa1\x0c\x02\x01\x01\xbf\x41\x06\xa0\x00\x81\x01\xff",
                )
                .unwrap();
            assert!(finish(&mut q, &mut client, &mut server).is_err());
        } else {
            q.abandon(&mut client).unwrap();
        }
        q.abandon(&mut client).unwrap();
        assert_eq!(stats.drops.get(), 1);
        assert_eq!(q.progress().1, 0);
        assert!(q.poll(&mut client, context(), 1).is_err());
    }
}

#[test]
fn polling_log_min_signed_count_keeps_owned_start_and_exclusive_cursor() {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut q = {
        let start = vec![0, 0, 0, 0, 0, 1];
        let cursor = JournalCursor {
            time: start.clone(),
            entry_id: vec![0],
        };
        client
            .begin_query_log(
                JournalQuery {
                    start: Some(JournalStart::Time(&start)),
                    stop: Some(JournalStop::Entries(i32::MIN)),
                    after: Some(&cursor),
                    ..query()
                },
                LogQueryLimits::default(),
                70,
            )
            .unwrap()
    };
    take(&mut q, &mut client, &mut server);
    respond(&mut server, 1, &[1], true);
    let wire = take(&mut q, &mut client, &mut server);
    let (_, request) = decode_read_journal_request(&wire, JournalLimits::default()).unwrap();
    assert!(matches!(request.stop, Some(JournalStop::Entries(n)) if n == -i32::MAX));
    assert!(matches!(request.start, Some(JournalStart::Time(v)) if v == [0, 0, 0, 0, 0, 1]));
    assert_eq!(request.after.unwrap().entry_id, [1]);
    respond(&mut server, 2, &[], false);
    assert_eq!(finish(&mut q, &mut client, &mut server).unwrap().len(), 1);
}

#[test]
fn polling_log_recovery_counts_only_atomic_pages_and_survives_terminal_discard() {
    use crate::ied::logs::LogQueryOutcome;
    for ids in [&[2, 2][..], &[2, 1][..]] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut q = client
            .begin_query_log(query(), LogQueryLimits::default(), 70)
            .unwrap();
        let initial = q.recovery();
        assert_eq!(initial.accepted_pages, 0);
        take(&mut q, &mut client, &mut server);
        respond(&mut server, 1, &[1], true);
        take(&mut q, &mut client, &mut server);
        let first = q.recovery();
        assert_eq!(
            (
                first.requested_pages,
                first.accepted_pages,
                first.accepted_entries
            ),
            (2, 1, 1)
        );
        assert!(first.accepted_bytes > 0);
        respond(&mut server, 2, ids, false);
        assert!(finish(&mut q, &mut client, &mut server).is_err());
        let failure = q.recovery();
        assert_eq!(failure.outcome, LogQueryOutcome::Failed);
        assert_eq!(
            (
                failure.initial_invoke_id,
                failure.invoke_id,
                failure.deadline_ms
            ),
            (1, 2, 70)
        );
        assert_eq!(
            (
                failure.accepted_pages,
                failure.accepted_entries,
                failure.accepted_bytes
            ),
            (
                first.accepted_pages,
                first.accepted_entries,
                first.accepted_bytes
            )
        );
        assert_eq!(q.progress().1, 0);
        let writes = stats.writes.get();
        q.abandon(&mut client).unwrap();
        assert!(q.poll(&mut client, context(), 1).is_err());
        assert_eq!(q.recovery(), failure);
        assert_eq!(stats.writes.get(), writes);
    }
}

#[test]
fn polling_log_checkpoint_owns_context_retains_only_admitted_cursor_and_fences_replaced_association()
 {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let original = JournalCursor {
        time: vec![0, 0, 0, 1, 0, 1],
        entry_id: vec![77],
    };
    let request = JournalQuery {
        start: Some(JournalStart::Time(&[0, 0, 0, 0, 0, 1])),
        stop: Some(JournalStop::Entries(5)),
        after: Some(&original),
        ..query()
    };
    let mut q = client
        .begin_query_log(request, LogQueryLimits::default(), 70)
        .unwrap();
    assert!(q.checkpoint(1024).unwrap().is_none());
    take(&mut q, &mut client, &mut server);
    respond(&mut server, 1, &[255, 2], true);
    take(&mut q, &mut client, &mut server);
    let saved = q.recovery();
    assert!(q.checkpoint(1).is_err());
    assert_eq!(q.recovery(), saved);
    let checkpoint = q.checkpoint(1024).unwrap().unwrap();
    assert!(checkpoint.is_original_client(&client));
    assert_eq!(
        checkpoint.journal(),
        &JournalName::Domain(b"LD".to_vec(), b"LLN0$log".to_vec())
    );
    assert_eq!(checkpoint.cursor().entry_id, [2]);
    assert_eq!(checkpoint.initial_after(), Some(&original));
    assert_eq!(checkpoint.start(), request.start);
    assert_eq!(checkpoint.stop(), request.stop);
    assert_eq!(checkpoint.filters(), &[b"value".to_vec()]);
    assert_eq!(checkpoint.recovery(), saved);
    // Rejected duplicate page must not overwrite the accepted checkpoint with EntryID 3.
    respond(&mut server, 2, &[3, 3], false);
    assert!(finish(&mut q, &mut client, &mut server).is_err());
    let failed = q.checkpoint(1024).unwrap().unwrap();
    assert_eq!(failed.cursor(), checkpoint.cursor());
    assert_eq!(failed.recovery().accepted_entries, 2);
    let (replacement, _other_server, _) = pair();
    *client.mms_mut() = replacement;
    assert!(!checkpoint.is_original_client(&client));
    assert!(q.abandon(&mut client).is_err());
}

#[test]
fn polling_log_continuation_refuses_same_facade_with_replaced_mms_before_reading() {
    let (mms, _server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut q = client
        .begin_query_log(query(), LogQueryLimits::default(), 70)
        .unwrap();
    let saved = q.recovery();
    let (replacement, _other_server, stats) = pair();
    *client.mms_mut() = replacement;
    let writes = stats.writes.get();
    assert!(q.poll(&mut client, context(), 1).is_err());
    assert!(q.abandon(&mut client).is_err());
    assert_eq!(q.recovery(), saved);
    assert_eq!(stats.writes.get(), writes);
}
