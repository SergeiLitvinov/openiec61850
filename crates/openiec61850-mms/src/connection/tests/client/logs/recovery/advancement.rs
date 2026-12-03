//! Counted dense-position source fixtures; no positions are parsed from opaque EntryIDs.
use super::*;

fn dense(cursor: &JournalCursor) -> LogHistorySnapshot<'_> {
    let mut value = metadata(cursor);
    value.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
    value.anchor_position = Some(match cursor.entry_id.as_slice() {
        [2] => 11,
        [9] => 12,
        [17] => 13,
        _ => panic!("source fixture has no cursor mapping"),
    });
    value.next_position = 15;
    value
}
fn initial() -> LogQueryRecoveryState {
    retained_source(
        LogQueryLimits {
            max_pages: 5,
            ..Default::default()
        },
        JournalQuery {
            stop: Some(JournalStop::Entries(4)),
            ..request()
        },
        dense,
    )
}
fn start(
    state: &mut LogQueryRecoveryState,
    client: &mut IedClient<Pipe>,
    retained_from: u64,
) -> LogRecoveredQuery<std::io::Error> {
    let mut snapshot = dense(state.checkpoint().unwrap().cursor());
    snapshot.retained_from = retained_from;
    let observation = client
        .capture_log_history_observation(snapshot, 1024)
        .unwrap();
    state
        .begin_resume(client, Some(&observation), context(), 1, 10)
        .unwrap()
}
fn evidence(
    operation: &LogRecoveredQuery<std::io::Error>,
    client: &IedClient<Pipe>,
    candidate: bool,
    retained_from: u64,
) -> LogQueryHistoryEvidence {
    let cursor = if candidate {
        operation.pending_history_cursor().unwrap()
    } else {
        operation.checkpoint().cursor()
    };
    let mut snapshot = dense(cursor);
    snapshot.retained_from = retained_from;
    client
        .capture_log_recovery_evidence(operation.history_stage().unwrap(), snapshot, 1024)
        .unwrap()
}
fn wire(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    retained_from: u64,
    cursor: u8,
    remaining: i32,
) -> u32 {
    for _ in 0..10000 {
        let receipt = evidence(operation, client, false, retained_from);
        operation
            .poll(client, context(), 1, Some(&receipt))
            .unwrap();
        if let MmsPumpStatus::Event(MmsEvent::Data(bytes)) = server.pump(context(), 1).unwrap() {
            let (id, query) =
                decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            assert_eq!(query.after.unwrap().entry_id, [cursor]);
            assert_eq!(query.stop, Some(JournalStop::Entries(remaining)));
            return id;
        }
    }
    panic!("source-qualified request");
}
fn stage(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    retained_from: u64,
    id: u32,
    last: u8,
    more: bool,
) {
    stage_entries(operation, client, server, retained_from, id, &[last], more);
}
fn stage_entries(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    retained_from: u64,
    id: u32,
    ids: &[u8],
    more: bool,
) {
    let before = operation.recovery().accepted_entries;
    respond(server, id, ids, more);
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        let receipt = evidence(operation, client, false, retained_from);
        operation
            .poll(client, context(), 1, Some(&receipt))
            .unwrap();
        if operation.recovery().accepted_entries == before + ids.len() {
            assert_eq!(
                operation.pending_history_cursor().unwrap().entry_id,
                [*ids.last().unwrap()]
            );
            return;
        }
    }
    panic!("pending source-qualified page");
}

#[test]
fn dense_anchor_advances_over_consumed_eviction_and_survives_another_disconnect() {
    let mut state = initial();
    let (mms, mut server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = start(&mut state, &mut client, 10);
    let id = wire(&mut operation, &mut client, &mut server, 10, 2, 2);
    stage(&mut operation, &mut client, &mut server, 10, id, 9, true);
    let old_phase = evidence(&operation, &client, false, 10);
    let receipt = evidence(&operation, &client, true, 12);
    let before = operation.recovery();
    let writes = io_counts.writes.get();
    operation
        .advance_history(&mut client, context(), 1, receipt, 1024)
        .unwrap();
    assert_eq!(operation.checkpoint().cursor().entry_id, [9]);
    assert_eq!(operation.recovery(), before);
    assert!(operation.pending_history_cursor().is_none());
    assert!(
        operation
            .poll(&mut client, context(), 1, Some(&old_phase))
            .is_err()
    );
    let receipt = evidence(&operation, &client, false, 12);
    assert!(matches!(
        operation
            .poll(&mut client, context(), 1, Some(&receipt))
            .unwrap(),
        LogQueryEvent::Progress
    ));
    assert_eq!(io_counts.writes.get(), writes);
    wire(&mut operation, &mut client, &mut server, 12, 9, 1);
    drop(server);
    let mut failed = false;
    for _ in 0..10000 {
        let receipt = evidence(&operation, &client, false, 12);
        if operation
            .poll(&mut client, context(), 1, Some(&receipt))
            .is_err()
        {
            failed = true;
            break;
        }
    }
    assert!(failed);
    let mut state = operation
        .into_recovery(&mut client, context(), 1, 1024)
        .unwrap();
    assert_eq!(state.checkpoint().unwrap().cursor().entry_id, [9]);
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = start(&mut state, &mut client, 12);
    let id = wire(&mut operation, &mut client, &mut server, 12, 9, 1);
    stage(&mut operation, &mut client, &mut server, 12, id, 17, false);
    let receipt = evidence(&operation, &client, true, 13);
    operation
        .advance_history(&mut client, context(), 1, receipt, 1024)
        .unwrap();
    assert_eq!(operation.checkpoint().cursor().entry_id, [17]);
    assert_eq!(
        operation.checkpoint().recovery().outcome,
        LogQueryOutcome::InProgress
    );
    let receipt = evidence(&operation, &client, false, 13);
    let LogQueryEvent::Complete(entries) = operation
        .poll(&mut client, context(), 1, Some(&receipt))
        .unwrap()
    else {
        panic!("complete-only result");
    };
    assert_eq!(
        entries
            .iter()
            .map(|e| e.cursor.entry_id[0])
            .collect::<Vec<_>>(),
        [255, 2, 9, 17]
    );
    let result = operation.recovery();
    assert_eq!(
        (
            result.requested_pages,
            result.accepted_pages,
            result.accepted_entries,
            result.deadline_ms
        ),
        (5, 3, 4, 70)
    );
    assert_eq!(
        result.accepted_bytes,
        response_size(&[255, 2], true) + response_size(&[9], true) + response_size(&[17], false)
    );
    assert!(operation.poll(&mut client, context(), 1, None).is_err());
}

#[test]
fn dense_anchor_checks_source_namespace_counts_frontier_and_freshness_before_publication() {
    use LogHistoryReason as Reason;
    for reason in [
        Reason::RecordsSkipped,
        Reason::UnreadRecordsEvicted,
        Reason::PositionMismatch,
        Reason::AnchorAbsent,
        Reason::SourceChanged,
        Reason::HistoryChanged,
        Reason::MetadataRegression,
        Reason::ClockRegression,
        Reason::StaleEvidence,
    ] {
        let mut state = initial();
        let (mms, mut server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut operation = start(&mut state, &mut client, 10);
        let id = wire(&mut operation, &mut client, &mut server, 10, 2, 2);
        stage(&mut operation, &mut client, &mut server, 10, id, 9, true);
        let mut snapshot = dense(operation.pending_history_cursor().unwrap());
        match reason {
            Reason::RecordsSkipped => snapshot.anchor_position = Some(13),
            Reason::PositionMismatch => snapshot.anchor_position = Some(11),
            Reason::AnchorAbsent => snapshot.anchor_position = None,
            Reason::UnreadRecordsEvicted => {
                snapshot.anchor_position = None;
                snapshot.retained_from = 14;
            }
            Reason::SourceChanged => snapshot.source = b"different",
            Reason::HistoryChanged => snapshot.history = b"reset",
            Reason::MetadataRegression => snapshot.next_position = 14,
            Reason::ClockRegression => snapshot.observed_at_ms = 2,
            Reason::StaleEvidence => {}
            _ => unreachable!(),
        }
        let receipt = client
            .capture_log_recovery_evidence(operation.history_stage().unwrap(), snapshot, 1024)
            .unwrap();
        let writes = io_counts.writes.get();
        let now_ms = if reason == Reason::StaleEvidence {
            12
        } else {
            1
        };
        let Err(LogQueryResumeError::History(assessment)) =
            operation.advance_history(&mut client, context(), now_ms, receipt, 1024)
        else {
            panic!("history refusal");
        };
        assert_eq!(assessment.reason, reason);
        assert_eq!(
            assessment.status,
            if matches!(
                reason,
                Reason::RecordsSkipped | Reason::UnreadRecordsEvicted
            ) {
                LogHistoryStatus::LossDetected
            } else {
                LogHistoryStatus::Unverifiable
            }
        );
        assert_eq!(operation.recovery().outcome, LogQueryOutcome::Failed);
        assert!(operation.history_stage().is_none());
        assert!(
            operation
                .into_recovery(&mut client, context(), 1, 1024)
                .is_err()
        );
        assert_eq!(io_counts.writes.get(), writes);
    }
}

#[test]
fn dense_anchor_local_refusals_preserve_phase_and_late_stop_discards_staged_payloads() {
    let mut state = initial();
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = start(&mut state, &mut client, 10);
    let old_phase = evidence(&operation, &client, false, 10);
    let id = wire(&mut operation, &mut client, &mut server, 10, 2, 2);
    stage(&mut operation, &mut client, &mut server, 10, id, 9, true);
    assert!(
        operation
            .advance_history(&mut client, context(), 1, old_phase, 1024)
            .is_err()
    );
    let receipt = evidence(&operation, &client, true, 12);
    assert!(
        operation
            .advance_history(&mut client, context(), 1, receipt, 1)
            .is_err()
    );
    assert_eq!(operation.checkpoint().cursor().entry_id, [2]);
    let mut snapshot = dense(operation.pending_history_cursor().unwrap());
    snapshot.profile = LogHistoryProfile::AppendOnlyRetainedAnchor;
    let receipt = client
        .capture_log_recovery_evidence(operation.history_stage().unwrap(), snapshot, 1024)
        .unwrap();
    assert!(matches!(
        operation.advance_history(&mut client, context(), 1, receipt, 1024),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            status: LogHistoryStatus::Unsupported,
            ..
        }))
    ));
    assert!(operation.pending_history_cursor().is_some());
    let receipt = evidence(&operation, &client, true, 12);
    let cancellation = SecondCancel(core::cell::Cell::new(0));
    assert!(
        operation
            .advance_history(
                &mut client,
                OperationContext::new(100, &Clock, &cancellation),
                1,
                receipt,
                1024
            )
            .is_err()
    );
    assert_eq!(operation.checkpoint().cursor().entry_id, [2]);
    assert_eq!(operation.recovery().outcome, LogQueryOutcome::Failed);
    assert!(
        operation
            .into_recovery(&mut client, context(), 1, 1024)
            .is_err()
    );
}

#[test]
fn dense_anchor_counts_a_whole_page_and_legacy_profile_cannot_gain_dense_authority() {
    for dense_source in [false, true] {
        let mut state = if dense_source {
            initial()
        } else {
            retained_query(
                LogQueryLimits::default(),
                JournalQuery {
                    stop: Some(JournalStop::Entries(4)),
                    ..request()
                },
            )
        };
        let (mms, mut server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut operation = start(&mut state, &mut client, 10);
        let id = wire(&mut operation, &mut client, &mut server, 10, 2, 2);
        stage_entries(
            &mut operation,
            &mut client,
            &mut server,
            10,
            id,
            &[9, 17],
            false,
        );
        let receipt = evidence(&operation, &client, true, 13);
        let writes = io_counts.writes.get();
        let result = operation.advance_history(&mut client, context(), 1, receipt, 1024);
        let retained_from = if dense_source {
            result.unwrap();
            assert_eq!(operation.checkpoint().cursor().entry_id, [17]);
            13
        } else {
            assert!(matches!(
                result,
                Err(LogQueryResumeError::History(LogHistoryAssessment {
                    status: LogHistoryStatus::Unsupported,
                    ..
                }))
            ));
            assert_eq!(operation.checkpoint().cursor().entry_id, [2]);
            10
        };
        let receipt = evidence(&operation, &client, false, retained_from);
        let LogQueryEvent::Complete(entries) = operation
            .poll(&mut client, context(), 1, Some(&receipt))
            .unwrap()
        else {
            panic!("whole-page completion");
        };
        assert_eq!(entries.len(), 4);
        assert_eq!(writes, io_counts.writes.get());
    }
}

fn near_end(cursor: &JournalCursor) -> LogHistorySnapshot<'_> {
    let mut snapshot = dense(cursor);
    snapshot.anchor_position = Some(u64::MAX - 1);
    snapshot.retained_from = u64::MAX - 2;
    snapshot.next_position = u64::MAX;
    snapshot
}

#[test]
fn dense_anchor_position_exhaustion_never_wraps_or_qualifies_a_staged_page() {
    let mut state = retained_source(
        LogQueryLimits::default(),
        JournalQuery {
            stop: Some(JournalStop::Entries(5)),
            ..request()
        },
        near_end,
    );
    let (mms, mut server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(near_end(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let mut operation = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    let mut staged = false;
    for _ in 0..10000 {
        let receipt = client
            .capture_log_recovery_evidence(
                operation.history_stage().unwrap(),
                near_end(operation.checkpoint().cursor()),
                1024,
            )
            .unwrap();
        operation
            .poll(&mut client, context(), 1, Some(&receipt))
            .unwrap();
        if operation.recovery().accepted_entries == 4 {
            staged = true;
            break;
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(bytes)) = server.pump(context(), 1).unwrap() {
            let (id, _) = decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            respond(&mut server, id, &[9, 17], true);
        }
    }
    assert!(staged);
    let receipt = client
        .capture_log_recovery_evidence(
            operation.history_stage().unwrap(),
            near_end(operation.pending_history_cursor().unwrap()),
            1024,
        )
        .unwrap();
    let writes = io_counts.writes.get();
    assert!(matches!(
        operation.advance_history(&mut client, context(), 1, receipt, 1024),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            status: LogHistoryStatus::Unverifiable,
            reason: LogHistoryReason::PositionMismatch
        }))
    ));
    assert_eq!(operation.recovery().outcome, LogQueryOutcome::Failed);
    assert!(
        operation
            .into_recovery(&mut client, context(), 1, 1024)
            .is_err()
    );
    assert_eq!(writes, io_counts.writes.get());
}
