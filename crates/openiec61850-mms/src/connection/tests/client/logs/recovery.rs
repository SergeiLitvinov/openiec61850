//! Actual fragmented ReadJournal pages; explicit RAM source fixtures gate retained recovery.
use super::*;
use crate::ied::logs::*;
use openiec61850_platform::{Cancellation, NeverCancel};
mod advancement;
mod repeated;
struct Cancel;
impl Cancellation for Cancel {
    fn is_cancelled(&self) -> bool {
        true
    }
}
struct SecondCancel(core::cell::Cell<usize>);
impl Cancellation for SecondCancel {
    fn is_cancelled(&self) -> bool {
        let count = self.0.get();
        self.0.set(count + 1);
        count != 0
    }
}
struct SecondExpiry(core::cell::Cell<usize>);
impl openiec61850_platform::MonotonicClock for SecondExpiry {
    fn now_ms(&self) -> u64 {
        let count = self.0.get();
        self.0.set(count + 1);
        if count == 0 { 1 } else { 70 }
    }
}

fn request() -> JournalQuery<'static> {
    JournalQuery {
        variables: &[],
        stop: Some(JournalStop::Entries(3)),
        ..query()
    }
}
fn metadata(cursor: &JournalCursor) -> LogHistorySnapshot<'_> {
    LogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
        source: b"source",
        history: b"history",
        journal: request().name,
        cursor,
        anchor_position: Some(11),
        retained_from: 10,
        next_position: 14,
        observed_at_ms: 1,
    }
}
fn response_size(ids: &[u8], more: bool) -> usize {
    let entries: Vec<_> = ids
        .iter()
        .map(|id| JournalDataEntry {
            entry_id: vec![*id],
            time: vec![0, 0, 0, *id, 0, 1],
            variables: vec![(b"value".to_vec(), vec![0x83, 1, 1])],
        })
        .collect();
    let mut bytes = Vec::new();
    encode_read_journal_response(1, &entries, more, JournalLimits::default(), &mut bytes).unwrap();
    bytes.len()
}
fn retained(limits: LogQueryLimits) -> LogQueryRecoveryState {
    retained_query(limits, request())
}
fn retained_query(limits: LogQueryLimits, query: JournalQuery<'_>) -> LogQueryRecoveryState {
    retained_source(limits, query, metadata)
}
fn retained_source(
    limits: LogQueryLimits,
    query: JournalQuery<'_>,
    source: for<'a> fn(&'a JournalCursor) -> LogHistorySnapshot<'a>,
) -> LogQueryRecoveryState {
    retained_source_at(limits, query, source, 1)
}
fn retained_source_at(
    limits: LogQueryLimits,
    query: JournalQuery<'_>,
    source: for<'a> fn(&'a JournalCursor) -> LogHistorySnapshot<'a>,
    detach_at: u64,
) -> LogQueryRecoveryState {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = client
        .begin_recoverable_query_log(query, limits, 70)
        .unwrap();
    take(&mut operation, &mut client, &mut server);
    respond(&mut server, 1, &[255, 2], true);
    take(&mut operation, &mut client, &mut server);
    let checkpoint = operation.checkpoint(1024).unwrap().unwrap();
    let observation = client
        .capture_log_history_observation(source(checkpoint.cursor()), 1024)
        .unwrap();
    operation
        .admit_recovery_history(&client, observation, 1024, 1, 10)
        .unwrap();
    drop(server);
    let mut failed = false;
    for _ in 0..10000 {
        if operation.poll(&mut client, context(), 1).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed);
    assert_eq!(operation.recovery().accepted_entries, 2);
    assert_eq!(operation.progress().1, 2);
    let state = operation
        .take_recovery(&mut client, context(), detach_at)
        .unwrap();
    assert!(operation.take_recovery(&mut client, context(), 1).is_err());
    assert!(operation.checkpoint(1024).unwrap().is_none());
    state
}
fn proof(
    operation: &LogRecoveredQuery<std::io::Error>,
    client: &IedClient<Pipe>,
) -> LogQueryHistoryEvidence {
    let checkpoint = operation.checkpoint();
    let mut snapshot = if matches!(checkpoint.stop(), Some(JournalStop::Entries(count)) if count < 0)
    {
        reverse_metadata(checkpoint.cursor())
    } else {
        metadata(checkpoint.cursor())
    };
    if matches!(checkpoint.start(), Some(JournalStart::Entry(_))) {
        snapshot.retained_from = 11;
    }
    client
        .capture_log_recovery_evidence(operation.history_stage().unwrap(), snapshot, 1024)
        .unwrap()
}
fn pending_request(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> u32 {
    request_after(operation, client, server, 2)
}

fn request_after(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    cursor: u8,
) -> u32 {
    for _ in 0..10000 {
        let evidence = proof(operation, client);
        assert!(matches!(
            operation
                .poll(client, context(), 1, Some(&evidence))
                .unwrap(),
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(bytes)) = server.pump(context(), 1).unwrap() {
            let (id, query) =
                decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            assert_eq!(query.after.unwrap().entry_id, [cursor]);
            let expected = match operation.checkpoint().stop() {
                Some(JournalStop::Time(end)) => JournalStop::Time(end),
                Some(JournalStop::Entries(count)) if count < 0 => JournalStop::Entries(count + 2),
                _ => JournalStop::Entries(1),
            };
            assert_eq!(query.stop, Some(expected));
            let start = match operation.checkpoint().start() {
                Some(JournalStart::Entry(_)) => None,
                start => start,
            };
            assert_eq!(query.start, start);
            assert!(
                query.variables.iter().copied().eq(operation
                    .checkpoint()
                    .filters()
                    .iter()
                    .map(Vec::as_slice))
            );
            return id;
        }
    }
    panic!("resumed journal request");
}

fn reverse_metadata(cursor: &JournalCursor) -> LogHistorySnapshot<'_> {
    LogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyReverseRetainedAnchor,
        ..metadata(cursor)
    }
}

#[test]
fn retained_reverse_journal_preserves_signed_count_and_refuses_advanced_retention() {
    for (count, late_retention_change) in [(-3, false), (i32::MIN, false), (-3, true)] {
        let mut state = retained_source(
            LogQueryLimits::default(),
            JournalQuery {
                stop: Some(JournalStop::Entries(count)),
                ..request()
            },
            reverse_metadata,
        );
        let (mms, mut server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let snapshot = reverse_metadata(state.checkpoint().unwrap().cursor());
        let fresh = client
            .capture_log_history_observation(snapshot, 1024)
            .unwrap();
        let advanced = client
            .capture_log_history_observation(
                LogHistorySnapshot {
                    retained_from: snapshot.retained_from + 1,
                    ..snapshot
                },
                1024,
            )
            .unwrap();
        let writes = io_counts.writes.get();
        assert!(matches!(
            state.begin_resume(&mut client, Some(&advanced), context(), 1, 10),
            Err(LogQueryResumeError::History(LogHistoryAssessment {
                reason: LogHistoryReason::ReverseRetentionAdvanced,
                ..
            }))
        ));
        assert_eq!(io_counts.writes.get(), writes);
        assert!(!state.is_consumed());
        let mut resumed = state
            .begin_resume(&mut client, Some(&fresh), context(), 1, 10)
            .unwrap();
        let id = pending_request(&mut resumed, &mut client, &mut server);
        respond(&mut server, id, &[1], false);
        wait_for_staged_entries(&mut resumed, &mut client, &mut server, 3);
        if late_retention_change {
            let mut snapshot = reverse_metadata(resumed.checkpoint().cursor());
            snapshot.retained_from += 1;
            let evidence = client
                .capture_log_recovery_evidence(resumed.history_stage().unwrap(), snapshot, 1024)
                .unwrap();
            assert!(matches!(
                resumed.poll(&mut client, context(), 1, Some(&evidence)),
                Err(LogQueryResumeError::History(LogHistoryAssessment {
                    reason: LogHistoryReason::ReverseRetentionAdvanced,
                    ..
                }))
            ));
            assert_eq!(resumed.recovery().outcome, LogQueryOutcome::Failed);
            assert!(resumed.history_stage().is_none());
            assert!(resumed.pending_history_cursor().is_none());
            assert!(
                resumed
                    .into_recovery(&mut client, context(), 1, 1024)
                    .is_err()
            );
            continue;
        }
        let evidence = proof(&resumed, &client);
        let LogQueryEvent::Complete(entries) = resumed
            .poll(&mut client, context(), 1, Some(&evidence))
            .unwrap()
        else {
            panic!("complete reverse journal");
        };
        assert!(
            entries
                .iter()
                .map(|entry| entry.cursor.entry_id[0])
                .eq([255, 2, 1])
        );
    }
}

fn stage_complete(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) {
    let id = pending_request(operation, client, server);
    respond(server, id, &[9], false);
    wait_for_staged_entries(operation, client, server, 3);
}

fn wait_for_staged_entries(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    entries: usize,
) {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        let evidence = proof(operation, client);
        assert!(matches!(
            operation
                .poll(client, context(), 1, Some(&evidence))
                .unwrap(),
            LogQueryEvent::Progress | LogQueryEvent::WouldBlock
        ));
        if operation.recovery().accepted_entries == entries {
            assert_eq!(operation.recovery().outcome, LogQueryOutcome::InProgress);
            return;
        }
    }
    panic!("source-gated completion");
}

#[test]
fn first_handoff_preserves_the_time_of_transport_loss() {
    let (mms, mut server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = client
        .begin_recoverable_query_log(request(), LogQueryLimits::default(), 70)
        .unwrap();
    take(&mut operation, &mut client, &mut server);
    respond(&mut server, 1, &[255, 2], true);
    take(&mut operation, &mut client, &mut server);
    let checkpoint = operation.checkpoint(1024).unwrap().unwrap();
    let observation = client
        .capture_log_history_observation(metadata(checkpoint.cursor()), 1024)
        .unwrap();
    operation
        .admit_recovery_history(&client, observation, 1024, 1, 10)
        .unwrap();
    drop(server);
    for _ in 0..10000 {
        if operation.poll(&mut client, context(), 8).is_err() {
            break;
        }
    }
    let accounting = operation.recovery();
    assert_eq!(accounting.outcome, LogQueryOutcome::Failed);
    let writes = counts.writes.get();
    assert!(matches!(
        operation.take_recovery(&mut client, context(), 7),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::ClockRegression,
            ..
        }))
    ));
    assert_eq!(operation.recovery(), accounting);
    assert_eq!(counts.writes.get(), writes);
    let state = operation.take_recovery(&mut client, context(), 8).unwrap();
    assert_eq!(state.recovery(), accounting);
    assert_eq!(state.resume_cursor().unwrap(), checkpoint.cursor());
}

#[test]
fn retained_log_rejects_clock_before_detach_without_consuming_owner() {
    let mut state = retained_source_at(LogQueryLimits::default(), request(), metadata, 2);
    let accounting = state.recovery();
    let (mms, _server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let writes = io_counts.writes.get();
    assert!(matches!(
        state.begin_resume(&mut client, Some(&observation), context(), 1, 10),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::ClockRegression,
            ..
        }))
    ));
    assert_eq!(state.recovery(), accounting);
    assert!(!state.is_consumed());
    assert_eq!(io_counts.writes.get(), writes);
    let resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 2, 10)
        .unwrap();
    assert_eq!(resumed.recovery().deadline_ms, accounting.deadline_ms);
    assert!(state.is_consumed());
}

#[test]
fn retained_log_recovery_owns_prefix_and_cycle_context_and_releases_once_after_post_io_proof() {
    let bytes = response_size(&[255, 2], true) + response_size(&[9], false);
    let mut state = retained(LogQueryLimits {
        max_pages: 3,
        max_entries: 3,
        max_bytes: bytes,
        ..Default::default()
    });
    let old = state.recovery();
    assert_eq!(
        (
            old.requested_pages,
            old.accepted_pages,
            old.accepted_entries,
            old.deadline_ms
        ),
        (2, 1, 2, 70)
    );
    let (mms, mut server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = io_counts.writes.get();
    assert!(matches!(
        state.begin_resume(&mut client, None, context(), 1, 10),
        Err(LogQueryResumeError::History(_))
    ));
    assert!(!state.is_consumed());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    assert!(state.is_consumed());
    assert!(
        state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .is_err()
    );
    assert!(matches!(
        resumed.poll(&mut client, context(), 1, None).unwrap(),
        LogQueryEvent::WouldBlock
    ));
    assert_eq!(io_counts.writes.get(), writes);
    let old_phase = proof(&resumed, &client);
    resumed
        .poll(&mut client, context(), 1, Some(&old_phase))
        .unwrap();
    let writes = io_counts.writes.get();
    assert!(
        resumed
            .poll(&mut client, context(), 1, Some(&old_phase))
            .is_err()
    );
    assert_eq!(io_counts.writes.get(), writes);
    stage_complete(&mut resumed, &mut client, &mut server);
    let evidence = proof(&resumed, &client);
    let LogQueryEvent::Complete(entries) = resumed
        .poll(&mut client, context(), 1, Some(&evidence))
        .unwrap()
    else {
        panic!("complete-only publication");
    };
    assert_eq!(
        entries
            .iter()
            .map(|v| v.cursor.entry_id.as_slice())
            .collect::<Vec<_>>(),
        [&[255][..], &[2][..], &[9][..]]
    );
    let final_state = resumed.recovery();
    assert_eq!(
        (
            final_state.requested_pages,
            final_state.accepted_pages,
            final_state.accepted_entries,
            final_state.accepted_bytes
        ),
        (3, 2, 3, bytes)
    );
    assert_eq!(
        (final_state.deadline_ms, final_state.outcome),
        (70, LogQueryOutcome::Confirmed)
    );
    assert!(resumed.poll(&mut client, context(), 1, None).is_err());
    assert!(resumed.history_stage().is_none());
}

#[test]
fn retained_log_recovery_rejects_old_cycle_members_and_never_refunds_quotas() {
    {
        let limits = LogQueryLimits {
            max_pages: 2,
            ..Default::default()
        };
        let mut state = retained(limits);
        let (mms, _server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let observation = client
            .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
            .unwrap();
        let writes = io_counts.writes.get();
        assert!(matches!(
            state.begin_resume(&mut client, Some(&observation), context(), 1, 10),
            Err(LogQueryResumeError::Invalid(_))
        ));
        assert!(!state.is_consumed());
        assert_eq!(io_counts.writes.get(), writes);
    }
    let mut state = retained(LogQueryLimits::default());
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    let id = pending_request(&mut resumed, &mut client, &mut server);
    respond(&mut server, id, &[255], false);
    let mut failed = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        let evidence = proof(&resumed, &client);
        if resumed
            .poll(&mut client, context(), 1, Some(&evidence))
            .is_err()
        {
            failed = true;
            break;
        }
    }
    assert!(failed);
    assert_eq!(resumed.recovery().outcome, LogQueryOutcome::Failed);
}

#[test]
fn owned_log_does_not_queue_continuation_at_exact_budget() {
    for (limits, expected) in [
        (
            LogQueryLimits {
                max_bytes: response_size(&[255, 2], true),
                ..Default::default()
            },
            "log byte budget exhausted before continuation",
        ),
        (
            LogQueryLimits {
                max_pages: 1,
                ..Default::default()
            },
            "log page budget exceeded",
        ),
    ] {
        let (mms, mut server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut operation = client
            .begin_recoverable_query_log(request(), limits, 70)
            .unwrap();
        take(&mut operation, &mut client, &mut server);
        let writes = io_counts.writes.get();
        respond(&mut server, 1, &[255, 2], true);
        assert!(matches!(
            finish(&mut operation, &mut client, &mut server),
            Err(IedError::Invalid(message)) if message == expected
        ));
        let state = operation.recovery();
        assert_eq!(
            (
                state.requested_pages,
                state.accepted_pages,
                state.accepted_entries
            ),
            (1, 0, 0)
        );
        assert_eq!(io_counts.writes.get(), writes);
        assert!(operation.checkpoint(1024).unwrap().is_none());
        assert_eq!(client.state(), MmsClientState::Ready);
    }
}

#[test]
fn retained_log_recovery_requires_new_history_after_each_accepted_cursor_and_cancellation_is_final()
{
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = client
        .begin_recoverable_query_log(
            JournalQuery {
                stop: None,
                ..request()
            },
            LogQueryLimits::default(),
            70,
        )
        .unwrap();
    take(&mut operation, &mut client, &mut server);
    respond(&mut server, 1, &[255, 2], true);
    take(&mut operation, &mut client, &mut server);
    let checkpoint = operation.checkpoint(1024).unwrap().unwrap();
    let observation = client
        .capture_log_history_observation(metadata(checkpoint.cursor()), 1024)
        .unwrap();
    operation
        .admit_recovery_history(&client, observation, 1024, 1, 10)
        .unwrap();
    respond(&mut server, 2, &[9], true);
    take(&mut operation, &mut client, &mut server);
    assert!(operation.take_recovery(&mut client, context(), 1).is_err());
    assert_eq!(client.state(), MmsClientState::Busy);
    let stopped = OperationContext::new(100, &Clock, &Cancel);
    assert!(operation.poll(&mut client, stopped, 1).is_err());
    assert!(operation.take_recovery(&mut client, context(), 1).is_err());
    let mut state = retained(LogQueryLimits::default());
    let (mms, _server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = io_counts.writes.get();
    assert!(
        state
            .begin_resume(&mut client, None, stopped, 1, 10)
            .is_err()
    );
    assert!(state.is_consumed());
    assert!(
        state
            .begin_resume(&mut client, None, context(), 1, 10)
            .is_err()
    );
    assert_eq!(io_counts.writes.get(), writes);
}

#[test]
fn retained_log_recovery_at_entry_limit_allows_only_an_empty_final_page() {
    for empty in [false, true] {
        let mut state = retained(LogQueryLimits {
            max_entries: 2,
            ..Default::default()
        });
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let observation = client
            .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
            .unwrap();
        let mut resumed = state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .unwrap();
        let id = pending_request(&mut resumed, &mut client, &mut server);
        respond(&mut server, id, if empty { &[] } else { &[9] }, false);
        let mut finished = false;
        for _ in 0..10000 {
            server.pump(context(), 1).unwrap();
            let evidence = proof(&resumed, &client);
            match resumed.poll(&mut client, context(), 1, Some(&evidence)) {
                Ok(LogQueryEvent::Complete(entries)) => {
                    assert!(empty);
                    assert_eq!(entries.len(), 2);
                    finished = true;
                    break;
                }
                Err(_) => {
                    assert!(!empty);
                    finished = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(finished);
    }
}

#[test]
fn retained_entry_start_uses_exclusive_cursor_when_original_start_is_evicted() {
    let start = JournalStart::Entry(b"\xff");
    let mut state = retained_query(
        LogQueryLimits::default(),
        JournalQuery {
            start: Some(start),
            ..request()
        },
    );
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut current = metadata(state.checkpoint().unwrap().cursor());
    current.retained_from = 11;
    let observation = client
        .capture_log_history_observation(current, 1024)
        .unwrap();
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    assert_eq!(resumed.checkpoint().start(), Some(start));
    stage_complete(&mut resumed, &mut client, &mut server);
    let evidence = proof(&resumed, &client);
    let LogQueryEvent::Complete(entries) = resumed
        .poll(&mut client, context(), 1, Some(&evidence))
        .unwrap()
    else {
        panic!("qualified entry-start recovery");
    };
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.cursor.entry_id.as_slice())
            .collect::<Vec<_>>(),
        [&[255][..], &[2][..], &[9][..]],
    );
}

#[test]
fn recoverable_entry_start_rejects_a_first_page_that_skips_the_entry_id() {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = client
        .begin_recoverable_query_log(
            JournalQuery {
                start: Some(JournalStart::Entry(b"missing")),
                ..request()
            },
            LogQueryLimits::default(),
            70,
        )
        .unwrap();
    take(&mut operation, &mut client, &mut server);
    respond(&mut server, 1, &[255, 2], true);
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match operation.poll(&mut client, context(), 1) {
            Err(IedError::Invalid("journal recovery start entry")) => {
                assert_eq!(operation.recovery().accepted_entries, 0);
                assert!(operation.checkpoint(1024).unwrap().is_none());
                return;
            }
            Ok(LogQueryEvent::Progress | LogQueryEvent::WouldBlock) => {}
            Err(error) => panic!("unexpected entry start error: {error:?}"),
            Ok(_) => panic!("wrong entry start was accepted"),
        }
    }
    panic!("entry-start response was not handled");
}

#[test]
fn retained_filtered_log_preserves_selectors_on_new_association() {
    let filters = [b"value".as_slice(), b"other".as_slice()];
    for stop in [
        JournalStop::Entries(3),
        JournalStop::Time(&[0, 0, 0, 0, 0, 2]),
    ] {
        let mut state = retained_query(
            LogQueryLimits::default(),
            JournalQuery {
                variables: &filters,
                start: Some(JournalStart::Time(&[0, 0, 0, 1, 0, 1])),
                stop: Some(stop),
                ..request()
            },
        );
        assert_eq!(state.recovery().accepted_entries, 2);
        let (mms, mut server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut incompatible = metadata(state.checkpoint().unwrap().cursor());
        incompatible.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
        let incompatible = client
            .capture_log_history_observation(incompatible, 1024)
            .unwrap();
        let writes = io_counts.writes.get();
        assert!(matches!(
            state.begin_resume(&mut client, Some(&incompatible), context(), 1, 10),
            Err(LogQueryResumeError::History(LogHistoryAssessment {
                status: LogHistoryStatus::Unsupported,
                reason: LogHistoryReason::QueryUnsupported
            }))
        ));
        assert!(!state.is_consumed());
        assert_eq!(io_counts.writes.get(), writes);
        let observation = client
            .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
            .unwrap();
        let mut resumed = state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .unwrap();
        assert!(
            resumed
                .checkpoint()
                .filters()
                .iter()
                .map(Vec::as_slice)
                .eq(filters)
        );
        let expected: &[u8] = if matches!(stop, JournalStop::Time(_)) {
            let id = pending_request(&mut resumed, &mut client, &mut server);
            respond(&mut server, id, &[9], true);
            let next = request_after(&mut resumed, &mut client, &mut server, 9);
            assert_ne!(id, next);
            respond(&mut server, next, &[17], false);
            wait_for_staged_entries(&mut resumed, &mut client, &mut server, 4);
            &[255, 2, 9, 17]
        } else {
            stage_complete(&mut resumed, &mut client, &mut server);
            &[255, 2, 9]
        };
        let evidence = proof(&resumed, &client);
        let LogQueryEvent::Complete(entries) = resumed
            .poll(&mut client, context(), 1, Some(&evidence))
            .unwrap()
        else {
            panic!("qualified filtered result");
        };
        assert!(
            entries
                .iter()
                .map(|entry| entry.cursor.entry_id.as_slice())
                .eq(expected.iter().map(core::slice::from_ref))
        );
    }
}

#[test]
fn retained_filtered_log_rejects_unrequested_variable_after_reconnect() {
    assert_recovery_selector_refusal(
        None,
        9,
        b"unrequested",
        "journal entry does not match recovery filter",
    );
}

#[test]
fn retained_log_rejects_entry_before_dated_start_without_time_stop() {
    assert_recovery_selector_refusal(
        Some(JournalStart::Time(&[0, 0, 0, 1, 0, 1])),
        0,
        b"value",
        "journal entry outside recovery time range",
    );
}

fn assert_recovery_selector_refusal(
    start: Option<JournalStart<'_>>,
    entry: u8,
    tag: &[u8],
    expected: &str,
) {
    let mut state = retained_query(
        LogQueryLimits::default(),
        JournalQuery {
            variables: &[b"value"],
            start,
            ..request()
        },
    );
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    let id = pending_request(&mut resumed, &mut client, &mut server);
    respond_with_tag(&mut server, id, &[entry], false, tag);
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        let evidence = proof(&resumed, &client);
        match resumed.poll(&mut client, context(), 1, Some(&evidence)) {
            Ok(LogQueryEvent::Progress | LogQueryEvent::WouldBlock) => (),
            Err(LogQueryResumeError::Operation(IedError::Invalid(message)))
                if message == expected =>
            {
                assert_eq!(resumed.recovery().accepted_entries, 2);
                assert_eq!(resumed.recovery().outcome, LogQueryOutcome::Failed);
                assert!(resumed.pending_history_cursor().is_none());
                return;
            }
            Err(error) => panic!("unexpected filtered recovery error: {error:?}"),
            Ok(_) => panic!("unexpected filtered recovery publication"),
        }
    }
    panic!("filtered recovery did not reject the page");
}

#[test]
fn staged_log_rejects_clock_regression_before_publication() {
    let mut state = retained(LogQueryLimits::default());
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    stage_complete(&mut resumed, &mut client, &mut server);
    let evidence = proof(&resumed, &client);
    assert!(matches!(
        resumed.poll(&mut client, context(), 5, None),
        Ok(LogQueryEvent::WouldBlock)
    ));
    assert!(matches!(
        resumed.poll(&mut client, context(), 4, Some(&evidence)),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::ClockRegression,
            ..
        }))
    ));
    assert_eq!(resumed.recovery().outcome, LogQueryOutcome::InProgress);
    assert!(
        matches!(resumed.poll(&mut client, context(), 5, Some(&evidence)),
        Ok(LogQueryEvent::Complete(entries)) if entries.len() == 3)
    );
}

#[test]
fn retained_log_recovery_discards_staged_complete_on_late_rotation_or_original_deadline() {
    for stop in 0..4 {
        let mut state = retained(LogQueryLimits::default());
        let (mms, mut server, _) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let observation = client
            .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
            .unwrap();
        let mut resumed = state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .unwrap();
        stage_complete(&mut resumed, &mut client, &mut server);
        if stop == 1 {
            let longer = OperationContext::new(1000, &Clock, &NeverCancel);
            assert!(matches!(
                resumed.poll(&mut client, longer, 70, None),
                Err(LogQueryResumeError::Operation(_))
            ));
        } else if stop == 2 {
            let clock = SecondExpiry(core::cell::Cell::new(0));
            let timed = OperationContext::new(1000, &clock, &NeverCancel);
            let evidence = proof(&resumed, &client);
            assert!(matches!(
                resumed.poll(&mut client, timed, 1, Some(&evidence)),
                Err(LogQueryResumeError::Operation(_))
            ));
        } else if stop == 3 {
            let cancellation = SecondCancel(core::cell::Cell::new(0));
            let stopped = OperationContext::new(1000, &Clock, &cancellation);
            let evidence = proof(&resumed, &client);
            assert!(matches!(
                resumed.poll(&mut client, stopped, 1, Some(&evidence)),
                Err(LogQueryResumeError::Operation(_))
            ));
        } else {
            let mut snapshot = metadata(resumed.checkpoint().cursor());
            snapshot.anchor_position = None;
            snapshot.retained_from = 13;
            snapshot.next_position = 14;
            let evidence = client
                .capture_log_recovery_evidence(resumed.history_stage().unwrap(), snapshot, 1024)
                .unwrap();
            assert!(matches!(
                resumed.poll(&mut client, context(), 1, Some(&evidence)),
                Err(LogQueryResumeError::History(LogHistoryAssessment {
                    status: LogHistoryStatus::Unverifiable,
                    ..
                }))
            ));
        }
        assert_eq!(resumed.recovery().outcome, LogQueryOutcome::Failed);
        assert!(resumed.history_stage().is_none());
        assert!(resumed.poll(&mut client, context(), 1, None).is_err());
    }
}
