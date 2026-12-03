//! Original wire pages plus explicit RAM metadata fixtures, not a production source adapter.
use super::*;
use crate::ied::logs::*;

struct Fixture {
    client: IedClient<Pipe>,
    checkpoint: LogQueryCheckpoint,
    _server: MmsConnection<Pipe>,
}
fn unfiltered() -> JournalQuery<'static> {
    JournalQuery {
        variables: &[],
        ..query()
    }
}
fn fixture(request: JournalQuery<'_>) -> Fixture {
    let (mms, mut server, _) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut traversal = client
        .begin_query_log(request, LogQueryLimits::default(), 70)
        .unwrap();
    take(&mut traversal, &mut client, &mut server);
    // Nonmonotonic EntryIDs and equal timestamps cannot serve as numeric/order evidence.
    let entries: Vec<_> = [255, 2]
        .into_iter()
        .map(|id| JournalDataEntry {
            entry_id: vec![id],
            time: vec![0, 0, 0, 7, 0, 1],
            variables: vec![(b"value".to_vec(), vec![0x83, 1, 1])],
        })
        .collect();
    let mut encoded = Vec::new();
    encode_read_journal_response(1, &entries, false, JournalLimits::default(), &mut encoded)
        .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert_eq!(
        finish(&mut traversal, &mut client, &mut server)
            .unwrap()
            .len(),
        2
    );
    let checkpoint = traversal.checkpoint(1024).unwrap().unwrap();
    Fixture {
        client,
        checkpoint,
        _server: server,
    }
}
fn snapshot(cursor: &JournalCursor) -> LogHistorySnapshot<'_> {
    LogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
        source: b"source",
        history: b"persistent-history",
        journal: unfiltered().name,
        cursor,
        anchor_position: Some(10),
        retained_from: 9,
        next_position: 11,
        observed_at_ms: 1,
    }
}
fn expect(value: LogHistoryAssessment, status: LogHistoryStatus, reason: LogHistoryReason) {
    assert_eq!(value, LogHistoryAssessment { status, reason });
}

#[test]
fn history_profile_retains_context_and_never_promotes_plain_wire_or_changes_accounting() {
    let mut original = fixture(unfiltered());
    let cursor = original.checkpoint.cursor();
    assert_eq!(cursor.entry_id, [2]);
    let saved = original.checkpoint.recovery();
    expect(
        original
            .checkpoint
            .bind_history(&original.client, None, 1, 10)
            .err()
            .unwrap(),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::NoEvidence,
    );
    assert!(
        original
            .client
            .capture_log_history_observation(snapshot(cursor), 1)
            .is_err()
    );
    let admitted = original
        .client
        .capture_log_history_observation(snapshot(cursor), 1024)
        .unwrap();
    let anchor = original
        .checkpoint
        .bind_history(&original.client, Some(&admitted), 1, 10)
        .unwrap();
    let (mms, _peer, stats) = pair();
    let mut current = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = stats.writes.get();
    original.client.disconnect();
    expect(
        anchor.assess_resume(&current, unfiltered(), None, 2, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::NoEvidence,
    );
    expect(
        anchor.assess_resume(&current, unfiltered(), Some(&admitted), 2, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::AssociationMismatch,
    );
    let mut next = snapshot(cursor);
    next.observed_at_ms = 2;
    next.next_position = 12;
    let fresh = current.capture_log_history_observation(next, 1024).unwrap();
    expect(
        anchor.assess_resume(&current, unfiltered(), Some(&fresh), 2, 10),
        LogHistoryStatus::ContinuityProven,
        LogHistoryReason::RetainedAnchor,
    );
    expect(
        anchor.assess_resume(&current, query(), Some(&fresh), 2, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::ContextChanged,
    );
    let changed = JournalCursor {
        time: cursor.time.clone(),
        entry_id: vec![3],
    };
    expect(
        anchor.assess_resume(
            &current,
            JournalQuery {
                after: Some(&changed),
                ..unfiltered()
            },
            Some(&fresh),
            2,
            10,
        ),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::ContextChanged,
    );
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(original.checkpoint.recovery(), saved);
    let (replacement, _peer, _) = pair();
    *current.mms_mut() = replacement;
    expect(
        anchor.assess_resume(&current, unfiltered(), Some(&fresh), 2, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::AssociationMismatch,
    );
}

#[test]
fn history_profile_reports_only_proven_unread_eviction_and_rejects_reuse_stale_and_changed_metadata()
 {
    let original = fixture(unfiltered());
    let cursor = original.checkpoint.cursor();
    let baseline = original
        .client
        .capture_log_history_observation(snapshot(cursor), 1024)
        .unwrap();
    let anchor = original
        .checkpoint
        .bind_history(&original.client, Some(&baseline), 1, 10)
        .unwrap();
    let (mms, _peer, _) = pair();
    let current = IedClient::from_mms(mms, VariableAccessLimits::default());
    for (first, next, position, status, reason) in [
        (
            9,
            12,
            Some(10),
            LogHistoryStatus::ContinuityProven,
            LogHistoryReason::RetainedAnchor,
        ),
        (
            12,
            13,
            None,
            LogHistoryStatus::Unverifiable,
            LogHistoryReason::AnchorAbsent,
        ),
        (
            11,
            11,
            None,
            LogHistoryStatus::Unverifiable,
            LogHistoryReason::AnchorAbsent,
        ),
        (
            9,
            12,
            None,
            LogHistoryStatus::Unverifiable,
            LogHistoryReason::InconsistentMetadata,
        ),
        (
            9,
            12,
            Some(11),
            LogHistoryStatus::Unverifiable,
            LogHistoryReason::AnchorReused,
        ),
        (
            8,
            12,
            Some(10),
            LogHistoryStatus::Unverifiable,
            LogHistoryReason::MetadataRegression,
        ),
    ] {
        let mut value = snapshot(cursor);
        value.retained_from = first;
        value.next_position = next;
        value.anchor_position = position;
        value.observed_at_ms = 2;
        let evidence = current
            .capture_log_history_observation(value, 1024)
            .unwrap();
        expect(
            anchor.assess_resume(&current, unfiltered(), Some(&evidence), 2, 10),
            status,
            reason,
        );
    }
    for reason in [
        LogHistoryReason::SourceChanged,
        LogHistoryReason::HistoryChanged,
        LogHistoryReason::ContextChanged,
    ] {
        let mut value = snapshot(cursor);
        match reason {
            LogHistoryReason::SourceChanged => value.source = b"other-source",
            LogHistoryReason::HistoryChanged => value.history = b"other-history",
            _ => value.journal = ObjectName::VmdSpecific(b"other-journal"),
        }
        let evidence = current
            .capture_log_history_observation(value, 1024)
            .unwrap();
        expect(
            anchor.assess_resume(&current, unfiltered(), Some(&evidence), 2, 10),
            LogHistoryStatus::Unverifiable,
            reason,
        );
    }
}

#[test]
fn history_profile_freshness_and_clock_domain_do_not_refresh_old_evidence() {
    let original = fixture(unfiltered());
    let cursor = original.checkpoint.cursor();
    let baseline = original
        .client
        .capture_log_history_observation(snapshot(cursor), 1024)
        .unwrap();
    let anchor = original
        .checkpoint
        .bind_history(&original.client, Some(&baseline), 1, 10)
        .unwrap();
    let (mms, _peer, _) = pair();
    let current = IedClient::from_mms(mms, VariableAccessLimits::default());
    let fresh = current
        .capture_log_history_observation(snapshot(cursor), 1024)
        .unwrap();
    expect(
        anchor.assess_resume(&current, unfiltered(), Some(&fresh), 0, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::ClockRegression,
    );
    expect(
        anchor.assess_resume(&current, unfiltered(), Some(&fresh), 20, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::StaleEvidence,
    );
    let mut value = snapshot(cursor);
    value.observed_at_ms = 0;
    let older = current
        .capture_log_history_observation(value, 1024)
        .unwrap();
    expect(
        anchor.assess_resume(&current, unfiltered(), Some(&older), 1, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::MetadataRegression,
    );
}

#[test]
fn history_profile_bounds_unsupported_queries_and_position_exhaustion_do_not_wrap() {
    for request in [
        query(),
        JournalQuery {
            stop: Some(JournalStop::Entries(-2)),
            ..unfiltered()
        },
        JournalQuery {
            start: Some(JournalStart::Time(&[0; 6])),
            ..unfiltered()
        },
        JournalQuery {
            stop: Some(JournalStop::Time(&[0; 6])),
            ..unfiltered()
        },
        JournalQuery {
            start: Some(JournalStart::Time(&[0, 0, 0, 0, 0, 2])),
            stop: Some(JournalStop::Time(&[0, 0, 0, 1, 0, 1])),
            ..unfiltered()
        },
        JournalQuery {
            name: ObjectName::AssociationSpecific(b"log"),
            ..unfiltered()
        },
    ] {
        let original = fixture(request);
        let mut value = snapshot(original.checkpoint.cursor());
        value.journal = request.name;
        if (!request.variables.is_empty() || request.start.is_some())
            && !matches!(request.stop, Some(JournalStop::Time(_)))
        {
            value.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
        }
        let evidence = original
            .client
            .capture_log_history_observation(value, 1024)
            .unwrap();
        expect(
            original
                .checkpoint
                .bind_history(&original.client, Some(&evidence), 1, 10)
                .err()
                .unwrap(),
            LogHistoryStatus::Unsupported,
            LogHistoryReason::QueryUnsupported,
        );
    }
    let original = fixture(unfiltered());
    let cursor = original.checkpoint.cursor();
    for (position, first, next) in [(Some(11), 3, 11), (Some(2), 3, 11), (None, 12, 11)] {
        let mut value = snapshot(cursor);
        value.anchor_position = position;
        value.retained_from = first;
        value.next_position = next;
        assert!(
            original
                .client
                .capture_log_history_observation(value, 1024)
                .is_err()
        );
    }
    let mut value = snapshot(cursor);
    value.anchor_position = Some(u64::MAX - 1);
    value.retained_from = u64::MAX - 2;
    value.next_position = u64::MAX;
    let evidence = original
        .client
        .capture_log_history_observation(value, 1024)
        .unwrap();
    let anchor = original
        .checkpoint
        .bind_history(&original.client, Some(&evidence), 1, 10)
        .unwrap();
    let mut value = snapshot(cursor);
    value.anchor_position = None;
    value.retained_from = u64::MAX;
    value.next_position = u64::MAX;
    let evicted = original
        .client
        .capture_log_history_observation(value, 1024)
        .unwrap();
    expect(
        anchor.assess_resume(&original.client, unfiltered(), Some(&evicted), 1, 10),
        LogHistoryStatus::Unverifiable,
        LogHistoryReason::AnchorAbsent,
    );
    let mut value = snapshot(cursor);
    value.profile = LogHistoryProfile::Unsupported;
    let unsupported = original
        .client
        .capture_log_history_observation(value, 1024)
        .unwrap();
    expect(
        anchor.assess_resume(&original.client, unfiltered(), Some(&unsupported), 1, 10),
        LogHistoryStatus::Unsupported,
        LogHistoryReason::ProfileUnsupported,
    );
}
