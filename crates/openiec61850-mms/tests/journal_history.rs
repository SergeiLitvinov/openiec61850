//! Shared no-alloc source rules, not authenticated device/source acceptance.
use openiec61850_mms::{journal::*, variable_access::ObjectName};

fn snapshot() -> BorrowedLogHistorySnapshot<'static> {
    BorrowedLogHistorySnapshot {
        profile: LogHistoryProfile::AppendOnlyRetainedAnchor,
        source: b"source",
        history: b"history",
        journal: ObjectName::VmdSpecific(b"log"),
        cursor: BorrowedJournalCursor {
            time: b"\0\0\0\x07",
            entry_id: b"\xff",
        },
        anchor_position: Some(7),
        retained_from: 6,
        next_position: 9,
        observed_at_ms: 1,
    }
}
#[test]
fn borrowed_history_refuses_missing_changed_evicted_and_association_scoped_evidence() {
    let old = snapshot();
    assert_eq!(
        old.assess_resume(None, 1, 10).reason,
        LogHistoryReason::NoEvidence
    );
    assert_eq!(
        old.assess_resume(Some(old), 1, 10).status,
        LogHistoryStatus::ContinuityProven
    );
    let mut current = old;
    current.anchor_position = None;
    current.retained_from = 8;
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::AnchorAbsent
    );
    current.retained_from = 9;
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).status,
        LogHistoryStatus::Unverifiable
    );
    let mut dense = old;
    dense.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
    assert_eq!(
        dense.assess_resume(Some(current), 1, 10).status,
        LogHistoryStatus::Unverifiable
    );
    current.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).status,
        LogHistoryStatus::Unverifiable
    );
    assert_eq!(
        dense.assess_resume(Some(current), 1, 10).status,
        LogHistoryStatus::LossDetected
    );
    current = old;
    current.anchor_position = Some(8);
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::AnchorReused
    );
    current.history = b"reset";
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::HistoryChanged
    );
    current = old;
    current.source = b"replacement";
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::SourceChanged
    );
    current = old;
    current.cursor.entry_id = b"\x02";
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::ContextChanged
    );
    current = old;
    current.journal = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"log",
    };
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::ContextChanged
    );
    current.journal = ObjectName::AssociationSpecific(b"log");
    assert_eq!(
        current.assess_resume(Some(current), 1, 10).status,
        LogHistoryStatus::Unsupported
    );
}
#[test]
fn reverse_history_cannot_replace_or_be_replaced_by_forward_evidence() {
    let forward = snapshot();
    let mut reverse = forward;
    reverse.profile = LogHistoryProfile::AppendOnlyReverseRetainedAnchor;
    for (original, replacement) in [(forward, reverse), (reverse, forward)] {
        let assessment = original.assess_resume(Some(replacement), 1, 10);
        assert_eq!(assessment.status, LogHistoryStatus::Unsupported);
        assert_eq!(assessment.reason, LogHistoryReason::ProfileUnsupported);
    }
    assert_eq!(
        reverse.assess_resume(Some(reverse), 1, 10).status,
        LogHistoryStatus::ContinuityProven
    );
}

#[test]
fn borrowed_dense_history_bridges_consumed_eviction_without_numeric_ids_or_wrap() {
    let mut old = snapshot();
    old.profile = LogHistoryProfile::AppendOnlyDenseRetainedAnchor;
    let mut current = old;
    current.cursor.entry_id = b"\x02";
    current.anchor_position = Some(9);
    current.retained_from = 9;
    current.next_position = 12;
    assert_eq!(old.validate_advance(current, 2, 1, 10), Ok(()));
    current.anchor_position = Some(10);
    assert_eq!(
        old.validate_advance(current, 2, 1, 10).unwrap_err().reason,
        LogHistoryReason::RecordsSkipped
    );
    let reused = BorrowedLogHistorySnapshot {
        cursor: old.cursor,
        ..current
    };
    let refusal = old.validate_advance(reused, 2, 1, 10).unwrap_err();
    assert_eq!(refusal.status, LogHistoryStatus::Unverifiable);
    assert_eq!(refusal.reason, LogHistoryReason::AnchorReused);
    current.anchor_position = Some(8);
    current.retained_from = 8;
    assert_eq!(
        old.validate_advance(current, 2, 1, 10).unwrap_err().reason,
        LogHistoryReason::PositionMismatch
    );
    current.anchor_position = None;
    current.retained_from = 10;
    assert_eq!(
        old.validate_advance(current, 2, 1, 10).unwrap_err().reason,
        LogHistoryReason::AnchorAbsent
    );
    current.retained_from = 11;
    let loss = old.validate_advance(current, 2, 1, 10).unwrap_err();
    assert_eq!(loss.status, LogHistoryStatus::LossDetected);
    assert_eq!(loss.reason, LogHistoryReason::UnreadRecordsEvicted);
    current = old;
    current.cursor.entry_id = b"\x02";
    assert_eq!(
        old.validate_advance(current, 0, 1, 10).unwrap_err().reason,
        LogHistoryReason::PositionMismatch
    );
    old.anchor_position = Some(u64::MAX - 1);
    old.retained_from = u64::MAX - 2;
    old.next_position = u64::MAX;
    current = old;
    current.cursor.entry_id = b"\x02";
    assert_eq!(
        old.validate_advance(current, 2, 1, 10).unwrap_err().reason,
        LogHistoryReason::PositionMismatch
    );
    current.anchor_position = None;
    current.retained_from = u64::MAX;
    current.cursor = old.cursor;
    assert_eq!(
        old.assess_resume(Some(current), 1, 10).reason,
        LogHistoryReason::AnchorAbsent
    );
    assert_eq!(
        snapshot()
            .validate_advance(old, 1, 1, 10)
            .unwrap_err()
            .status,
        LogHistoryStatus::Unsupported
    );
}
#[test]
fn malformed_cursor_cannot_prove_journal_continuity() {
    let original = snapshot();
    for cursor in [
        BorrowedJournalCursor {
            time: &[0xff; 4],
            ..original.cursor
        },
        BorrowedJournalCursor {
            entry_id: b"",
            ..original.cursor
        },
    ] {
        let malformed = BorrowedLogHistorySnapshot { cursor, ..original };
        let assessment = malformed.assess_resume(Some(malformed), 1, 10);
        assert_eq!(assessment.status, LogHistoryStatus::Unverifiable);
        assert_eq!(assessment.reason, LogHistoryReason::InconsistentMetadata);
    }
}

#[test]
fn borrowed_history_checks_freshness_but_does_not_expire_an_admitted_historical_baseline() {
    let old = snapshot();
    let mut current = old;
    current.observed_at_ms = 20;
    assert_eq!(
        old.assess_resume(Some(current), 20, 0).status,
        LogHistoryStatus::ContinuityProven
    );
    assert_eq!(
        old.assess_resume(Some(current), 19, 1).reason,
        LogHistoryReason::ClockRegression
    );
    assert_eq!(
        old.assess_resume(Some(current), 22, 1).reason,
        LogHistoryReason::StaleEvidence
    );
    current = old;
    current.next_position = 8;
    assert_eq!(
        old.assess_resume(Some(current), 1, 1).reason,
        LogHistoryReason::MetadataRegression
    );
    current.source = b"";
    assert_eq!(
        current.validate(1, 1).unwrap_err().reason,
        LogHistoryReason::InconsistentMetadata
    );
    current = old;
    current.anchor_position = Some(9);
    assert_eq!(
        current.validate(1, 1).unwrap_err().reason,
        LogHistoryReason::InconsistentMetadata
    );
    current.profile = LogHistoryProfile::Unsupported;
    assert_eq!(
        current.validate(1, 1).unwrap_err().status,
        LogHistoryStatus::Unsupported
    );
}
