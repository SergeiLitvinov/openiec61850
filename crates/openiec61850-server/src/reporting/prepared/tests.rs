use super::*;
use crate::reporting::{ReportConfig, ReportLimits, TriggerOptions};
use openiec61850_mms::data::{Data, decode_data};

fn engine(class: ReportClass, capacity: usize, integrity: bool) -> ReportEngine {
    let mut engine = ReportEngine::new(
        ReportConfig {
            report_id: "report".into(),
            data_set: "LD/LLN0$set".into(),
            class,
            configuration_revision: 3,
            buffer_time: 10,
            integrity_period: integrity.then_some(100),
            triggers: TriggerOptions::all(),
        },
        ["LD/a", "LD/b", "LD/c"]
            .into_iter()
            .map(Into::into)
            .collect(),
        ReportLimits {
            max_pending_events: capacity,
            ..ReportLimits::default()
        },
    )
    .unwrap();
    engine.enable(0).unwrap();
    engine
}
fn record(engine: &mut ReportEngine, member: usize, value: u64, time: u64) {
    engine
        .record_data(
            member,
            &Data::Unsigned(value),
            InclusionReason::DataChange,
            time,
        )
        .unwrap();
}
fn prepared(engine: &mut ReportEngine, now: u64, cap: usize) -> Report {
    let mut plan = engine.prepare_poll(now, cap).unwrap();
    let report = plan.report.take().unwrap();
    engine.stage_prepared(plan);
    report
}

#[test]
fn read_only_preparation_does_not_advance_or_allocate_the_rest_of_the_queue() {
    let mut engine = engine(ReportClass::Buffered, 4, false);
    record(&mut engine, 0, 1, 0);
    record(&mut engine, 1, 2, 0);
    let before = (
        engine.pending_bytes,
        engine.next_emit,
        engine.next_entry_id,
        engine.sequence_number,
    );
    let first = engine.prepare_poll(10, 1).unwrap().report.unwrap();
    assert_eq!(first, engine.prepare_poll(10, 1).unwrap().report.unwrap());
    assert_eq!(
        (
            engine.pending_bytes,
            engine.next_emit,
            engine.next_entry_id,
            engine.sequence_number
        ),
        before
    );
    assert_eq!(engine.pending.len(), 2);
    assert!(engine.prepared.is_none());
    assert!(first.more_segments);
    assert_eq!(first.subsequence_number, Some(0));
}

#[test]
fn admission_preserves_new_tail_and_its_coalescing_deadline() {
    let mut engine = engine(ReportClass::Buffered, 4, false);
    record(&mut engine, 0, 1, 0);
    let first = prepared(&mut engine, 10, 1);
    record(&mut engine, 0, 2, 11);
    assert_eq!(engine.pending.len(), 2);
    assert_eq!(engine.next_sequence_number(), 0);
    assert!(matches!(engine.poll(11), Err(ReportError::SegmentActive)));
    engine.admit_prepared();
    assert_eq!(engine.pending.len(), 1);
    assert!(engine.poll(20).unwrap().is_none());
    let second = engine.poll(21).unwrap().unwrap();
    assert_eq!(first.entry_id, Some(1));
    assert_eq!(second.entry_id, Some(2));
    assert_eq!(second.sequence_number, 1);
    assert_eq!(
        decode_data(&second.entries[0].encoded_value).unwrap(),
        Data::Unsigned(2)
    );
    engine.general_interrogation(22).unwrap();
    let latest = engine.poll(32).unwrap().unwrap();
    assert_eq!(
        decode_data(&latest.entries[0].encoded_value).unwrap(),
        Data::Unsigned(2)
    );
}

#[test]
fn evicted_prepared_prefix_is_not_subtracted_from_new_events_on_admission() {
    let mut engine = engine(ReportClass::Buffered, 1, false);
    record(&mut engine, 0, 1, 0);
    let first = prepared(&mut engine, 10, 1);
    record(&mut engine, 0, 2, 11);
    engine.admit_prepared();
    assert_eq!(engine.pending.len(), 1);
    assert!(engine.has_buffer_overflow());
    let second = engine.poll(21).unwrap().unwrap();
    assert_ne!(first.entry_id, second.entry_id);
    assert!(second.buffer_overflow);
    assert_eq!(
        decode_data(&second.entries[0].encoded_value).unwrap(),
        Data::Unsigned(2)
    );
    assert_eq!(engine.pending_bytes, 0);
}

#[test]
fn segmented_preparation_protects_remaining_members_and_preserves_new_overflow() {
    let mut engine = engine(ReportClass::Buffered, 3, false);
    for member in 0..3 {
        record(&mut engine, member, member as u64, 0);
    }
    let first = prepared(&mut engine, 10, 1);
    record(&mut engine, 0, 9, 11); // Full active logical report: existing policy drops the new event.
    assert_eq!(engine.pending.len(), 3);
    assert!(engine.has_buffer_overflow());
    engine.admit_prepared();
    let second = engine.poll_with_entry_limit(11, 1).unwrap().unwrap();
    let third = engine.poll_with_entry_limit(11, 1).unwrap().unwrap();
    assert_eq!(
        (first.entry_id, second.entry_id, third.entry_id),
        (Some(1), Some(1), Some(1))
    );
    assert_eq!(
        (
            first.subsequence_number,
            second.subsequence_number,
            third.subsequence_number
        ),
        (Some(0), Some(1), Some(2))
    );
    assert_eq!(
        (
            first.more_segments,
            second.more_segments,
            third.more_segments
        ),
        (true, true, false)
    );
    assert_eq!(
        (
            first.entries[0].member_index,
            second.entries[0].member_index,
            third.entries[0].member_index
        ),
        (0, 1, 2)
    );
    assert!(engine.has_buffer_overflow());
    record(&mut engine, 0, 10, 12);
    assert!(engine.poll(22).unwrap().unwrap().buffer_overflow);
}

#[test]
fn integrity_preview_stages_eviction_and_segments_without_overwriting_new_values() {
    let mut engine = engine(ReportClass::Buffered, 3, true);
    record(&mut engine, 0, 1, 0);
    record(&mut engine, 1, 2, 0);
    engine.set_current_encoded(2, &[0x86, 1, 3]).unwrap();
    let first = prepared(&mut engine, 100, 1);
    assert_eq!(first.entries[0].reason, InclusionReason::Integrity);
    assert!(first.buffer_overflow);
    assert_eq!(engine.pending.len(), 3);
    assert_eq!(engine.next_integrity, Some(200));
    record(&mut engine, 0, 9, 101); // Current value updates even when the protected queue is full.
    engine.admit_prepared();
    let second = engine.poll_with_entry_limit(101, 1).unwrap().unwrap();
    let third = engine.poll_with_entry_limit(101, 1).unwrap().unwrap();
    assert_eq!(second.entry_id, first.entry_id);
    assert_eq!(third.entry_id, first.entry_id);
    assert_eq!(
        decode_data(&third.entries[0].encoded_value).unwrap(),
        Data::Unsigned(3)
    );
    engine.general_interrogation(102).unwrap();
    let latest = engine.poll(112).unwrap().unwrap();
    assert_eq!(
        latest.entries[0].reason,
        InclusionReason::GeneralInterrogation
    );
    assert_eq!(
        decode_data(&latest.entries[0].encoded_value).unwrap(),
        Data::Unsigned(9)
    );
}

#[test]
fn discarded_integrity_preview_and_time_overflow_preserve_live_schedule() {
    let mut engine = engine(ReportClass::Buffered, 3, true);
    record(&mut engine, 0, 1, 0);
    let before = (
        engine.pending.len(),
        engine.pending_bytes,
        engine.next_emit,
        engine.next_integrity,
        engine.next_event_ordinal,
    );
    assert!(engine.prepare_poll(100, 1).unwrap().report.is_some());
    assert_eq!(
        (
            engine.pending.len(),
            engine.pending_bytes,
            engine.next_emit,
            engine.next_integrity,
            engine.next_event_ordinal
        ),
        before
    );
    assert!(matches!(
        engine.prepare_poll(u64::MAX, 1),
        Err(ReportError::TimeOverflow)
    ));
    assert_eq!(
        (
            engine.pending.len(),
            engine.pending_bytes,
            engine.next_emit,
            engine.next_integrity,
            engine.next_event_ordinal
        ),
        before
    );
}

#[test]
fn due_integrity_without_a_frame_is_scheduled_once_and_waits_for_buffer_time() {
    let mut engine = engine(ReportClass::Buffered, 3, true);
    engine.set_current_encoded(0, &[0x86, 1, 7]).unwrap();
    assert!(engine.poll(100).unwrap().is_none());
    assert_eq!(engine.pending.len(), 1);
    assert_eq!(engine.next_integrity, Some(200));
    assert!(engine.poll(109).unwrap().is_none());
    let report = engine.poll(110).unwrap().unwrap();
    assert_eq!(report.entries[0].reason, InclusionReason::Integrity);
    assert_eq!(report.entries[0].recorded_at, 100);
}

#[test]
fn disconnect_before_admission_restores_due_prefix_without_reusing_consumed_ids() {
    let mut engine = engine(ReportClass::Buffered, 4, false);
    record(&mut engine, 0, 1, 0);
    record(&mut engine, 1, 2, 0);
    let first = prepared(&mut engine, 10, 1);
    record(&mut engine, 0, 3, 11);
    engine.disable();
    assert!(engine.prepared.is_none());
    assert_eq!(engine.pending.len(), 3);
    engine.enable(12).unwrap();
    let retry = engine.poll_with_entry_limit(12, 1).unwrap().unwrap();
    assert_eq!(retry, first);
    let last = engine.poll_with_entry_limit(12, 1).unwrap().unwrap();
    assert_eq!(last.entry_id, first.entry_id);
    let subsequent = engine.poll(21).unwrap().unwrap();
    assert_eq!(subsequent.entry_id, Some(2));
    assert_eq!(
        decode_data(&subsequent.entries[0].encoded_value).unwrap(),
        Data::Unsigned(3)
    );
}

#[test]
fn unbuffered_interleaving_refuses_capacity_and_keeps_valid_pending_events() {
    let mut engine = engine(ReportClass::Unbuffered, 1, false);
    record(&mut engine, 0, 1, 0);
    let first = prepared(&mut engine, 10, 1);
    assert_eq!(first.entry_id, None);
    assert!(matches!(
        engine.record_data(0, &Data::Unsigned(2), InclusionReason::DataChange, 11),
        Err(ReportError::QueueLimit)
    ));
    engine.admit_prepared();
    assert!(engine.pending.is_empty());
    engine.general_interrogation(12).unwrap();
    let report = engine.poll(22).unwrap().unwrap();
    assert_eq!(report.sequence_number, 1);
    assert_eq!(
        decode_data(&report.entries[0].encoded_value).unwrap(),
        Data::Unsigned(2)
    );
}

#[test]
fn unbuffered_integrity_capacity_refusal_is_atomic() {
    let mut engine = engine(ReportClass::Unbuffered, 1, true);
    record(&mut engine, 0, 1, 0);
    assert!(matches!(
        engine.prepare_poll(100, 1),
        Err(ReportError::QueueLimit)
    ));
    assert_eq!(engine.pending.len(), 1);
    assert_eq!(engine.next_integrity, Some(100));
    assert_eq!(engine.sequence_number, 0);
}

#[test]
fn canceled_fresh_preparation_does_not_change_checkpoint_format_or_contents() {
    let mut engine = engine(ReportClass::Buffered, 4, false);
    record(&mut engine, 0, 1, 0);
    engine.disable();
    let mut before = Vec::new();
    engine.encode_checkpoint(&mut before).unwrap();
    engine.enable(0).unwrap();
    let first = prepared(&mut engine, 10, 1);
    assert!(engine.purge_pending().is_err());
    engine.disable();
    let mut after = Vec::new();
    engine.encode_checkpoint(&mut after).unwrap();
    assert_eq!(before, after);
    engine.restore_checkpoint(&after, 20).unwrap();
    engine.enable(20).unwrap();
    assert_eq!(engine.poll(20).unwrap().unwrap(), first);
    record(&mut engine, 0, 2, 21);
    assert_eq!(engine.poll(31).unwrap().unwrap().entry_id, Some(2));
}
