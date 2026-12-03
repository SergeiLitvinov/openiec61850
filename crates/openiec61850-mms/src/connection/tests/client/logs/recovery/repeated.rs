//! Multiple associations retain one source anchor and never restart whole-query allowances.
use super::*;
use openiec61850_alloc_profile::{CountingAllocator, fail_after};

#[global_allocator]
static CHECKPOINT_TEST_ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn initial_query_copy_refusal_does_not_queue_or_consume_an_invoke_id() {
    let (mms, _server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = counts.writes.get();
    assert!(matches!(
        fail_after(0, || client.begin_query_log(
            request(),
            LogQueryLimits::default(),
            70
        )),
        Err(IedError::Invalid("log checkpoint allocation failed"))
    ));
    assert_eq!(counts.writes.get(), writes);
    let operation = client
        .begin_query_log(request(), LogQueryLimits::default(), 70)
        .unwrap();
    assert_eq!(operation.initial_invoke_id(), 1);
}

#[test]
fn resume_encoding_allocation_refusal_preserves_owner_and_invoke_id() {
    use crate::{runner::MmsRunnerError, variable_access::VariableAccessError};
    let mut state = retained(LogQueryLimits::default());
    let accepted = state.recovery();
    let (mms, mut server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = counts.writes.get();
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();

    // The domain/item and resumed cursor each allocate two copied fields before encoding.
    let failure = fail_after(4, || {
        state.begin_resume(&mut client, Some(&observation), context(), 1, 10)
    });
    assert!(matches!(
        failure,
        Err(LogQueryResumeError::Operation(IedError::Client(
            MmsClientError::Protocol(MmsRunnerError::VariableAccess(
                VariableAccessError::AllocationFailed
            ))
        )))
    ));
    assert_eq!(counts.writes.get(), writes);
    assert_eq!(state.recovery(), accepted);
    let mut resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 1, 10)
        .unwrap();
    assert_eq!(
        wire_request(&mut resumed, &mut client, &mut server, 2, 1),
        1
    );
}

#[test]
fn checkpoint_allocation_refusal_keeps_the_original_query_retryable() {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = client
        .begin_recoverable_query_log(
            JournalQuery {
                variables: &[b"value"],
                ..request()
            },
            LogQueryLimits::default(),
            70,
        )
        .unwrap();
    take(&mut operation, &mut client, &mut server);
    respond(&mut server, 1, &[255, 2], true);
    take(&mut operation, &mut client, &mut server);
    let before = operation.recovery();
    let (_, cursor) = operation.checkpoint_identity(1024).unwrap().unwrap();
    for allowed in 0..32 {
        let result = fail_after(allowed, || operation.checkpoint(1024));
        assert_eq!(operation.recovery(), before);
        match result {
            Err(error) => assert_eq!(error, "log checkpoint allocation failed"),
            Ok(Some(checkpoint)) => {
                assert!(allowed > 1);
                assert_eq!(checkpoint.cursor(), cursor);
                assert_eq!(checkpoint.filters(), [b"value"]);
                return;
            }
            Ok(None) => panic!("accepted cursor disappeared"),
        }
    }
    panic!("checkpoint could not be retried");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture covers refusal and retry on the same association"
)]
fn history_capture_allocation_refusal_keeps_resume_admission_retryable() {
    use crate::journal::{BorrowedJournalCursor, BorrowedLogHistorySnapshot};
    let mut state = four_entries();
    let (mms, _server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let cursor = state.checkpoint().unwrap().cursor();
    let original = metadata(cursor);
    let snapshot = BorrowedLogHistorySnapshot {
        profile: original.profile,
        source: original.source,
        history: original.history,
        journal: original.journal,
        cursor: BorrowedJournalCursor {
            time: &cursor.time,
            entry_id: &cursor.entry_id,
        },
        anchor_position: original.anchor_position,
        retained_from: original.retained_from,
        next_position: original.next_position,
        observed_at_ms: original.observed_at_ms,
    };
    let before = state.recovery();
    let writes = counts.writes.get();
    for cursor in [
        BorrowedJournalCursor {
            time: &[0, 0, 0],
            ..snapshot.cursor
        },
        BorrowedJournalCursor {
            entry_id: &[],
            ..snapshot.cursor
        },
    ] {
        let malformed = BorrowedLogHistorySnapshot { cursor, ..snapshot };
        assert!(matches!(
            fail_after(0, || client
                .capture_borrowed_log_history_observation(malformed, 1024)),
            Err(LogHistoryCaptureError::InvalidMetadata)
        ));
    }
    assert!(matches!(
        fail_after(0, || client
            .capture_borrowed_log_history_observation(snapshot, 1)),
        Err(LogHistoryCaptureError::ByteLimit)
    ));
    let budget_without_name = snapshot.source.len()
        + snapshot.history.len()
        + snapshot.cursor.time.len()
        + snapshot.cursor.entry_id.len();
    assert!(matches!(
        fail_after(0, || client.capture_borrowed_log_history_observation(
            snapshot,
            budget_without_name
        )),
        Err(LogHistoryCaptureError::ByteLimit)
    ));
    let journal_bytes = match snapshot.journal {
        ObjectName::DomainSpecific { domain_id, item_id } => domain_id.len() + item_id.len(),
        _ => panic!("expected domain-specific journal fixture"),
    };
    for (source, history) in [
        (b"other".as_slice(), snapshot.history),
        (snapshot.source, b"old".as_slice()),
    ] {
        assert!(matches!(
            fail_after(0, || client
                .capture_log_history_for_source(snapshot, source, history, 1024)),
            Err(LogHistoryCaptureError::InvalidMetadata)
        ));
    }
    let unsupported = BorrowedLogHistorySnapshot {
        profile: LogHistoryProfile::Unsupported,
        ..snapshot
    };
    assert!(matches!(
        fail_after(0, || client.capture_log_history_for_source(
            unsupported,
            snapshot.source,
            snapshot.history,
            1024
        )),
        Err(LogHistoryCaptureError::InvalidMetadata)
    ));
    for now in [0, 3] {
        assert!(matches!(
            fail_after(0, || client.capture_fresh_log_history_for_source(
                snapshot,
                snapshot.source,
                snapshot.history,
                1024,
                now,
                1
            )),
            Err(LogHistoryCaptureError::InvalidMetadata)
        ));
    }
    for allowed in 0..16 {
        let capture = fail_after(allowed, || {
            client.capture_fresh_log_history_for_source(
                snapshot,
                snapshot.source,
                snapshot.history,
                budget_without_name + journal_bytes,
                2,
                1,
            )
        });
        assert_eq!(state.recovery(), before);
        assert_eq!(counts.writes.get(), writes);
        match capture {
            Err(error) => assert_eq!(error, LogHistoryCaptureError::Allocation),
            Ok(observation) => {
                assert!(allowed > 1);
                let resumed = state
                    .begin_resume(&mut client, Some(&observation), context(), 1, 10)
                    .unwrap();
                assert_eq!(resumed.recovery().deadline_ms, before.deadline_ms);
                assert_eq!(resumed.recovery().accepted_entries, before.accepted_entries);
                assert_eq!(
                    resumed.recovery().requested_pages,
                    before.requested_pages + 1
                );
                return;
            }
        }
    }
    panic!("history observation could not be retried");
}

fn resume(
    state: &mut LogQueryRecoveryState,
    client: &mut IedClient<Pipe>,
) -> LogRecoveredQuery<std::io::Error> {
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    state
        .begin_resume(client, Some(&observation), context(), 1, 10)
        .unwrap()
}
fn wire_request(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    cursor: u8,
    remaining: i32,
) -> u32 {
    for _ in 0..10000 {
        let evidence = proof(operation, client);
        operation
            .poll(client, context(), 1, Some(&evidence))
            .unwrap();
        if let MmsPumpStatus::Event(MmsEvent::Data(bytes)) = server.pump(context(), 1).unwrap() {
            let (id, query) =
                decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            assert_eq!(query.after.unwrap().entry_id, [cursor]);
            assert_eq!(query.stop, Some(JournalStop::Entries(remaining)));
            return id;
        }
    }
    panic!("resumed request");
}
fn fail(operation: &mut LogRecoveredQuery<std::io::Error>, client: &mut IedClient<Pipe>) {
    fail_at(operation, client, 1);
}

fn fail_at(
    operation: &mut LogRecoveredQuery<std::io::Error>,
    client: &mut IedClient<Pipe>,
    now: u64,
) {
    for _ in 0..10000 {
        let mut snapshot = metadata(operation.checkpoint().cursor());
        snapshot.observed_at_ms = now;
        let evidence = client
            .capture_log_recovery_evidence(operation.history_stage().unwrap(), snapshot, 1024)
            .unwrap();
        match operation.poll(client, context(), now, Some(&evidence)) {
            Ok(_) => (),
            Err(LogQueryResumeError::Operation(IedError::Client(_))) => {
                assert_eq!(operation.recovery().outcome, LogQueryOutcome::Failed);
                return;
            }
            Err(error) => panic!("expected transport EOF, got {error:?}"),
        }
    }
    panic!("transport EOF");
}

#[test]
fn repeated_recovery_keeps_clock_floor_after_transport_loss() {
    let mut state = four_entries();
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = resume(&mut state, &mut client);
    wire_request(&mut operation, &mut client, &mut server, 2, 2);
    drop(server);
    fail_at(&mut operation, &mut client, 5);
    assert!(operation.history_stage().is_none());
    let accounting = operation.recovery();
    let Err((operation, error)) = operation.into_recovery(&mut client, context(), 4, 1024) else {
        panic!("detached with regressed clock");
    };
    assert!(matches!(
        error,
        LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::ClockRegression,
            ..
        })
    ));
    assert_eq!(operation.recovery(), accounting);
    let mut state = operation
        .into_recovery(&mut client, context(), 5, 1024)
        .unwrap();
    let (mms, _server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let writes = io_counts.writes.get();
    assert!(matches!(
        state.begin_resume(&mut client, Some(&observation), context(), 4, 10),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::ClockRegression,
            ..
        }))
    ));
    assert_eq!(io_counts.writes.get(), writes);
    assert_eq!(state.recovery(), accounting);
    assert!(matches!(
        state.begin_resume(&mut client, Some(&observation), context(), 5, 10),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::MetadataRegression,
            ..
        }))
    ));
    assert_eq!(state.recovery(), accounting);
    assert_eq!(io_counts.writes.get(), writes);
    let mut current = metadata(state.checkpoint().unwrap().cursor());
    current.observed_at_ms = 5;
    let observation = client
        .capture_log_history_observation(current, 1024)
        .unwrap();
    let resumed = state
        .begin_resume(&mut client, Some(&observation), context(), 5, 10)
        .unwrap();
    assert_eq!(resumed.recovery().deadline_ms, accounting.deadline_ms);
    assert_eq!(
        resumed.recovery().accepted_entries,
        accounting.accepted_entries
    );
    assert_eq!(
        resumed.recovery().requested_pages,
        accounting.requested_pages + 1
    );
}

#[test]
fn resumed_query_rejects_a_source_frontier_or_retention_rollback_before_io() {
    for retention in [true, false] {
        let mut state = four_entries();
        let (mms, _server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut current = metadata(state.checkpoint().unwrap().cursor());
        if retention {
            current.retained_from += 1;
        } else {
            current.next_position += 1;
        }
        let observation = client
            .capture_log_history_observation(current, 1024)
            .unwrap();
        let mut resumed = state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .unwrap();
        let regressed = proof(&resumed, &client);
        let writes = io_counts.writes.get();
        assert!(matches!(
            resumed.poll(&mut client, context(), 1, Some(&regressed)),
            Err(LogQueryResumeError::History(LogHistoryAssessment {
                reason: LogHistoryReason::MetadataRegression,
                ..
            }))
        ));
        assert_eq!(io_counts.writes.get(), writes);
        assert_eq!(resumed.recovery().outcome, LogQueryOutcome::Failed);
    }
}

#[test]
fn reused_anchor_invalidates_prefix_even_if_old_coordinates_reappear() {
    let mut state = four_entries();
    let (mms, _server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let original = metadata(state.checkpoint().unwrap().cursor());
    let before = client
        .capture_log_history_observation(original, 1024)
        .unwrap();
    let reused = client
        .capture_log_history_observation(
            LogHistorySnapshot {
                anchor_position: Some(12),
                ..original
            },
            1024,
        )
        .unwrap();
    let writes = counts.writes.get();
    assert!(matches!(
        state.begin_resume(&mut client, Some(&reused), context(), 1, 10),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::AnchorReused,
            status: LogHistoryStatus::Unverifiable
        }))
    ));
    assert!(state.is_consumed());
    assert!(
        state
            .begin_resume(&mut client, Some(&before), context(), 1, 10)
            .is_err()
    );
    assert_eq!(counts.writes.get(), writes);
}

fn four_entries() -> LogQueryRecoveryState {
    retained_query(
        LogQueryLimits {
            max_pages: 5,
            ..Default::default()
        },
        JournalQuery {
            stop: Some(JournalStop::Entries(4)),
            ..request()
        },
    )
}

#[test]
fn post_io_phase_uses_the_time_after_transport_activity() {
    struct TransportClock<'a>(&'a Stats, usize);
    impl openiec61850_platform::MonotonicClock for TransportClock<'_> {
        fn now_ms(&self) -> u64 {
            if self.0.writes.get() == self.1 { 1 } else { 4 }
        }
    }

    let mut state = four_entries();
    let (mms, _server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = resume(&mut state, &mut client);
    let old_evidence = proof(&operation, &client);
    let initial_transmits = counts.writes.get();
    let transport_clock = TransportClock(&counts, initial_transmits);
    let live = OperationContext::new(100, &transport_clock, &openiec61850_platform::NeverCancel);
    assert!(matches!(
        operation
            .poll(&mut client, live, 1, Some(&old_evidence))
            .unwrap(),
        LogQueryEvent::Progress
    ));
    assert!(counts.writes.get() > initial_transmits);
    let history_checkpoint = operation.history_stage().unwrap();
    let mut snapshot = metadata(operation.checkpoint().cursor());
    assert!(
        client
            .capture_log_recovery_evidence(history_checkpoint, snapshot, 1024)
            .is_err()
    );
    snapshot.observed_at_ms = 4;
    let fresh = client
        .capture_log_recovery_evidence(history_checkpoint, snapshot, 1024)
        .unwrap();
    let writes = counts.writes.get();
    assert!(matches!(
        operation.poll(&mut client, live, 1, Some(&fresh)),
        Err(LogQueryResumeError::History(LogHistoryAssessment {
            reason: LogHistoryReason::ClockRegression,
            ..
        }))
    ));
    assert!(matches!(
        operation.poll(&mut client, live, 4, Some(&fresh)).unwrap(),
        LogQueryEvent::Progress | LogQueryEvent::WouldBlock
    ));
    assert_eq!(counts.writes.get(), writes);
}

#[test]
fn live_clock_prevents_reusing_stale_evidence_with_an_old_poll_timestamp() {
    struct LaterClock;
    impl openiec61850_platform::MonotonicClock for LaterClock {
        fn now_ms(&self) -> u64 {
            12
        }
    }
    let later = OperationContext::new(100, &LaterClock, &openiec61850_platform::NeverCancel);
    let assert_stale = |assessment: LogHistoryAssessment| {
        assert_eq!(assessment.reason, LogHistoryReason::StaleEvidence);
    };
    let mut state = four_entries();
    let (mms, _server, counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let accounting = state.recovery();
    let writes = counts.writes.get();
    match state.begin_resume(&mut client, Some(&observation), later, 1, 10) {
        Err(LogQueryResumeError::History(assessment)) => assert_stale(assessment),
        _ => panic!("accepted stale admission evidence"),
    }
    assert_eq!(state.recovery(), accounting);
    assert!(matches!(
        state.begin_resume(&mut client, Some(&observation), context(), 1, 10),
        Err(LogQueryResumeError::History(a)) if a.reason == LogHistoryReason::ClockRegression
    ));
    assert_eq!(counts.writes.get(), writes);
    // Start an independent traversal to exercise expiry after successful admission.
    let mut state = four_entries();
    let mut operation = resume(&mut state, &mut client);
    let evidence = proof(&operation, &client);
    match operation.poll(&mut client, later, 1, Some(&evidence)) {
        Err(LogQueryResumeError::History(assessment)) => assert_stale(assessment),
        _ => panic!("accepted stale turn evidence"),
    }
    assert_eq!(operation.recovery().outcome, LogQueryOutcome::Failed);
    assert_eq!(counts.writes.get(), writes);
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::result_large_err,
    reason = "Exercise the complete recovery lifecycle and assert return of the original operation on allocation refusal"
)]
fn repeated_recovery_moves_qualified_new_pages_and_preserves_original_anchor_and_accounting() {
    let mut state = four_entries();
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = resume(&mut state, &mut client);
    let id = wire_request(&mut operation, &mut client, &mut server, 2, 2);
    respond(&mut server, id, &[9], true);
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        let evidence = proof(&operation, &client);
        operation
            .poll(&mut client, context(), 1, Some(&evidence))
            .unwrap();
        if operation.recovery().accepted_entries == 3 {
            break;
        }
    }
    assert_eq!(operation.recovery().accepted_entries, 3);
    // The wire accepted the page, but its post-I/O evidence has not yet qualified it.
    let (mut operation, _) = operation
        .into_recovery(&mut client, context(), 1, 1024)
        .err()
        .unwrap();
    let evidence = proof(&operation, &client);
    assert!(matches!(
        operation
            .poll(&mut client, context(), 1, Some(&evidence))
            .unwrap(),
        LogQueryEvent::Progress
    ));
    // A failed context-copy preflight returns the unique owner, not a fork of its pages.
    let (mut operation, _) = operation
        .into_recovery(&mut client, context(), 1, 1)
        .err()
        .unwrap();
    let accounting = operation.recovery();
    for allowed in 0..2 {
        let Err((original, LogQueryResumeError::Invalid("log checkpoint allocation failed"))) =
            fail_after(allowed, || {
                operation.into_recovery(&mut client, context(), 1, 1024)
            })
        else {
            panic!("cursor allocation failure must return the original operation");
        };
        assert_eq!(original.recovery(), accounting);
        operation = original;
    }
    wire_request(&mut operation, &mut client, &mut server, 9, 1);
    drop(server);
    fail(&mut operation, &mut client);
    let mut state = operation
        .into_recovery(&mut client, context(), 1, 1024)
        .unwrap();
    assert_eq!(state.checkpoint().unwrap().cursor().entry_id, [2]);
    assert_eq!(state.resume_cursor().unwrap().entry_id, [9]);
    assert_eq!(
        (
            state.recovery().requested_pages,
            state.recovery().accepted_pages,
            state.recovery().accepted_entries
        ),
        (4, 2, 3)
    );
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = resume(&mut state, &mut client);
    let id = wire_request(&mut operation, &mut client, &mut server, 9, 1);
    respond(&mut server, id, &[17], false);
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        let evidence = proof(&operation, &client);
        if let LogQueryEvent::Complete(entries) = operation
            .poll(&mut client, context(), 1, Some(&evidence))
            .unwrap()
        {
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
                response_size(&[255, 2], true)
                    + response_size(&[9], true)
                    + response_size(&[17], false)
            );
            operation.abandon(&mut client).unwrap();
            assert_eq!(operation.recovery().outcome, LogQueryOutcome::Confirmed);
            assert!(
                operation
                    .into_recovery(&mut client, context(), 1, 1024)
                    .is_err()
            );
            return;
        }
    }
    panic!("complete after second reconnect");
}

#[test]
fn repeated_recovery_preserves_owner_on_wrong_association_but_abandonment_and_stop_retire_it() {
    for stopped in [false, true] {
        let mut state = retained(LogQueryLimits::default());
        let (mms, _server, io_counts) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let operation = resume(&mut state, &mut client);
        let (wrong, _other_server, _) = pair();
        let mut wrong = IedClient::from_mms(wrong, VariableAccessLimits::default());
        let writes = io_counts.writes.get();
        let (mut operation, _) = operation
            .into_recovery(&mut wrong, context(), 1, 1024)
            .err()
            .unwrap();
        assert_eq!(writes, io_counts.writes.get());
        assert!(operation.history_stage().is_some());
        if stopped {
            let (returned, _) = operation
                .into_recovery(
                    &mut client,
                    OperationContext::new(100, &Clock, &Cancel),
                    1,
                    1024,
                )
                .err()
                .unwrap();
            operation = returned;
            assert_eq!(operation.recovery().outcome, LogQueryOutcome::Failed);
        } else {
            operation.abandon(&mut client).unwrap();
            assert_eq!(operation.recovery().outcome, LogQueryOutcome::Abandoned);
        }
        assert!(
            operation
                .into_recovery(&mut client, context(), 1, 1024)
                .is_err()
        );
        assert_eq!(writes, io_counts.writes.get());
    }
}

#[test]
fn repeated_recovery_requires_original_anchor_and_never_treats_cursor_alone_as_evidence() {
    for dense in [false, true] {
        for loss in [false, true] {
            let mut state = retained_source(
                LogQueryLimits::default(),
                request(),
                if dense { dense_metadata } else { metadata },
            );
            let (mms, _server, _) = pair();
            let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
            let operation = resume(&mut state, &mut client);
            let mut state = operation
                .into_recovery(&mut client, context(), 1, 1024)
                .unwrap();
            let (mms, _server, io_counts) = pair();
            let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
            let writes = io_counts.writes.get();
            assert!(
                state
                    .begin_resume(&mut client, None, context(), 1, 10)
                    .is_err()
            );
            assert!(!state.is_consumed());
            let mut snapshot = metadata(state.checkpoint().unwrap().cursor());
            if dense {
                snapshot.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
            }
            if loss {
                snapshot.anchor_position = None;
                snapshot.retained_from = 13;
            } else {
                snapshot.history = b"different-source-history";
            }
            let observation = client
                .capture_log_history_observation(snapshot, 1024)
                .unwrap();
            assert!(
                state
                    .begin_resume(&mut client, Some(&observation), context(), 1, 10)
                    .is_err()
            );
            assert_eq!(state.is_consumed(), loss && dense);
            if loss && dense {
                assert_eq!(state.recovery().outcome, LogQueryOutcome::Failed);
            }
            assert_eq!(writes, io_counts.writes.get());
        }
    }
}
fn dense_metadata(cursor: &JournalCursor) -> LogHistorySnapshot<'_> {
    let mut snapshot = metadata(cursor);
    snapshot.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
    snapshot
}

#[test]
fn repeated_recovery_charges_unanswered_reads_and_observed_stop_is_final() {
    let mut state = retained(LogQueryLimits {
        max_pages: 3,
        ..Default::default()
    });
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut operation = resume(&mut state, &mut client);
    pending_request(&mut operation, &mut client, &mut server);
    drop(server);
    fail(&mut operation, &mut client);
    let mut state = operation
        .into_recovery(&mut client, context(), 1, 1024)
        .unwrap();
    assert_eq!(state.recovery().requested_pages, 3);
    let (mms, _server, io_counts) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let observation = client
        .capture_log_history_observation(metadata(state.checkpoint().unwrap().cursor()), 1024)
        .unwrap();
    let writes = io_counts.writes.get();
    assert!(
        state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .is_err()
    );
    assert_eq!(writes, io_counts.writes.get());
    assert!(!state.is_consumed());
    assert!(
        state
            .begin_resume(
                &mut client,
                Some(&observation),
                OperationContext::new(100, &Clock, &Cancel),
                1,
                10
            )
            .is_err()
    );
    assert!(state.is_consumed());
    assert!(
        state
            .begin_resume(&mut client, Some(&observation), context(), 1, 10)
            .is_err()
    );
}
