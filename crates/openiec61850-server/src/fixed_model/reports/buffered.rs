//! Bounded BRCB replay retained independently of transport acknowledgement.
//! IEC 61850-7-2 Ed.2.1, TISSUE 1038; PROVISIONAL pending independent acceptance.
use crate::reporting::Report;
use alloc::collections::VecDeque;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
use alloc::string::String;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

struct ReplaySchema {
    members: Vec<String>,
    options: [u8; 2],
}
#[derive(Clone)]
struct Entry {
    report: Arc<Report>,
    schema: Option<Arc<ReplaySchema>>,
    time: [u8; 6],
    bytes: usize,
}
/// Cursor-only transaction. The history is borrowed during preparation and stays live
/// until queue admission. It cannot be edited by the owning connection in between.
#[derive(Clone, Copy)]
pub(super) struct ReplayAdvance {
    replay: Option<(usize, usize, u16)>,
    continuation: Option<(u64, u16)>,
    entry_id: u64,
    time: [u8; 6],
}
impl ReplayAdvance {
    pub(super) const fn entry_id(self) -> u64 {
        self.entry_id
    }
}
#[derive(Clone)]
pub(super) struct Buffered {
    entries: VecDeque<Entry>,
    bytes: usize,
    discarded_id: Option<u64>,
    maximum_bytes: usize,
    maximum_entries: usize,
    replay: Option<(usize, usize, u16)>,
    continuation: Option<(u64, u16)>,
    pub(super) segmented_overflow: Option<(u64, bool)>,
    pub(super) entry_id: u64,
    pub(super) time: [u8; 6],
    pub(super) overflow: bool,
    pub(super) reservation_seconds: i16,
    pub(super) peer: Vec<u8>,
    pub(super) identity: Vec<u8>,
    pub(super) expires: Option<u64>,
}
impl Buffered {
    #[cfg(all(test, feature = "std"))]
    pub(super) fn profile_records(&self) -> usize {
        self.entries.len()
    }
    pub(super) fn new(maximum_entries: usize, maximum_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
            discarded_id: None,
            maximum_entries,
            maximum_bytes,
            replay: None,
            continuation: None,
            segmented_overflow: None,
            entry_id: 0,
            time: [0; 6],
            overflow: false,
            reservation_seconds: 0,
            peer: Vec::new(),
            identity: Vec::new(),
            expires: None,
        }
    }
    // The owning control must separately reject live owners and prepared output.
    // Once disconnected, a rewind cursor is retained history, not active delivery.
    pub(super) fn engineering_discardable(&self, discard_history: bool) -> bool {
        self.peer.is_empty()
            && self.identity.is_empty()
            && self.expires.is_none()
            && self.reservation_seconds == 0
            && (discard_history || (self.entries.is_empty() && self.replay.is_none()))
    }

    pub(super) fn replay_schema(&self) -> Option<(&[String], [u8; 2])> {
        let (index, _, _) = self.replay?;
        let schema = self.entries.get(index)?.schema.as_ref()?;
        Some((&schema.members, schema.options))
    }

    // Run on the staged clone. Charge each retained entry for its schema so
    // eviction releases its budget independently even when the allocation is shared.
    pub(super) fn preserve_schema(
        &mut self,
        members: &[String],
        options: [u8; 2],
    ) -> Result<(), super::FixedModelError> {
        let count = self.entries.iter().filter(|e| e.schema.is_none()).count();
        if count == 0 {
            return Ok(());
        }
        let cost = members
            .iter()
            .fold(core::mem::size_of::<ReplaySchema>(), |n, member| {
                n.saturating_add(core::mem::size_of::<String>())
                    .saturating_add(member.len())
            });
        let bytes = cost
            .checked_mul(count)
            .and_then(|extra| self.bytes.checked_add(extra))
            .filter(|total| *total <= self.maximum_bytes)
            .ok_or(super::FixedModelError::ResourceLimit(
                "buffered replay schema",
            ))?;
        let schema = Arc::new(ReplaySchema {
            members: members.to_vec(),
            options,
        });
        for entry in self.entries.iter_mut().filter(|e| e.schema.is_none()) {
            entry.schema = Some(schema.clone());
            entry.bytes += cost;
        }
        self.bytes = bytes;
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.discarded_id = None;
        self.replay = None;
        self.continuation = None;
        self.segmented_overflow = None;
        self.entry_id = 0;
        self.time = [0; 6];
        self.overflow = false;
    }
    pub(super) fn retain(&mut self, report: Report, time: [u8; 6]) {
        self.entry_id = report.entry_id.unwrap_or(0);
        self.time = time;
        if self.discarded_id.is_some() && self.discarded_id == report.entry_id {
            return;
        }
        self.discarded_id = None;
        let bytes = report
            .entries
            .iter()
            .fold(0usize, |n, e| {
                n.saturating_add(e.encoded_value.len())
                    .saturating_add(e.member_reference.len())
                    .saturating_add(64)
            })
            .saturating_add(report.report_id.len())
            .saturating_add(report.data_set.len())
            .saturating_add(128);
        // Evict complete identifiers, including all previously retained segments of an entry.
        while !self.entries.is_empty()
            && (self.entries.len() >= self.maximum_entries
                || self.bytes.saturating_add(bytes) > self.maximum_bytes)
        {
            let mut removed = 0;
            let oldest = self.entries.front().and_then(|e| e.report.entry_id);
            while self
                .entries
                .front()
                .is_some_and(|e| e.report.entry_id == oldest)
            {
                if let Some(entry) = self.entries.pop_front() {
                    self.bytes -= entry.bytes;
                    removed += 1;
                }
            }
            self.replay = self.replay.map(|(index, offset, sequence)| {
                if index < removed {
                    (0, 0, 0)
                } else {
                    (index - removed, offset, sequence)
                }
            });
            self.overflow = true;
            if oldest == report.entry_id {
                self.discarded_id = report.entry_id;
                return;
            }
        }
        if bytes > self.maximum_bytes || self.maximum_entries == 0 {
            self.discarded_id = report.entry_id;
            self.overflow = true;
            return;
        }
        self.bytes += bytes;
        self.entries.push_back(Entry {
            report: Arc::new(report),
            schema: None,
            time,
            bytes,
        });
    }
    pub(super) fn rewind(&mut self) {
        self.continuation = None;
        self.segmented_overflow = None;
        self.replay = (!self.entries.is_empty()).then_some((0, 0, 0));
    }
    pub(super) fn seek(&mut self, id: u64) -> bool {
        if id == 0 {
            self.overflow = true;
            self.rewind();
            self.entry_id = 0;
            self.time = [0; 6];
            return true;
        }
        let Some(index) = self
            .entries
            .iter()
            .rposition(|e| e.report.entry_id == Some(id) && !e.report.more_segments)
        else {
            self.rewind();
            self.overflow = true;
            return false;
        };
        self.entry_id = id;
        self.continuation = None;
        self.segmented_overflow = None;
        self.time = self.entries[index].time;
        self.replay = (index + 1 < self.entries.len()).then_some((index + 1, 0, 0));
        true
    }
    #[cfg(test)]
    fn next(&mut self, maximum: usize) -> Option<(Report, [u8; 6])> {
        let (report, time, advance) = self.prepare_next(maximum)?;
        self.commit_next(advance);
        Some((report, time))
    }
    /// Select only the emitted segment; do not copy or advance the retained history.
    pub(super) fn prepare_next(&self, maximum: usize) -> Option<(Report, [u8; 6], ReplayAdvance)> {
        if maximum == 0 {
            return None;
        }
        let (index, offset, subsequence) = self.replay?;
        let entry = self.entries.get(index)?;
        let source = entry.report.as_ref();
        let end = offset.saturating_add(maximum).min(source.entries.len());
        let within = end < source.entries.len();
        let mut report = Report {
            report_id: source.report_id.clone(),
            data_set: source.data_set.clone(),
            configuration_revision: source.configuration_revision,
            sequence_number: source.sequence_number,
            entry_id: source.entry_id,
            subsequence_number: source.subsequence_number,
            buffer_overflow: source.buffer_overflow,
            more_segments: source.more_segments,
            entries: source.entries[offset..end].to_vec(),
        };
        let continued = within || report.more_segments;
        report.more_segments = continued;
        if continued || subsequence > 0 || report.subsequence_number.is_some() {
            report.subsequence_number = Some(subsequence);
        }
        report.buffer_overflow |= self.overflow;
        let time = entry.time;
        let replay = if within {
            Some((index, end, subsequence.saturating_add(1)))
        } else if index + 1 < self.entries.len() {
            Some((
                index + 1,
                0,
                if continued {
                    subsequence.saturating_add(1)
                } else {
                    0
                },
            ))
        } else {
            None
        };
        let advance = ReplayAdvance {
            replay,
            // Replay may split a stored prefix into more wire segments. The
            // engine still numbers the unsent tail from the original prefix.
            continuation: if continued && replay.is_none() {
                report
                    .entry_id
                    .zip(source.subsequence_number)
                    .map(|(id, original)| (id, subsequence.wrapping_sub(original)))
            } else {
                None
            },
            entry_id: report.entry_id.unwrap_or(0),
            time,
        };
        Some((report, time, advance))
    }
    pub(super) fn commit_next(&mut self, advance: ReplayAdvance) {
        self.replay = advance.replay;
        self.continuation = advance.continuation;
        self.entry_id = advance.entry_id;
        self.time = advance.time;
        self.overflow = false;
    }

    pub(super) fn fresh_subsequence(&self, report: &Report) -> Option<u16> {
        let offset = self
            .continuation
            .filter(|&(id, _)| report.entry_id == Some(id))
            .map_or(0, |(_, offset)| offset);
        report
            .subsequence_number
            .map(|number| number.wrapping_add(offset))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporting::{InclusionReason, ReportEntry};
    fn report(id: u64, more: bool) -> Report {
        Report {
            report_id: "r".into(),
            data_set: "d".into(),
            configuration_revision: 1,
            sequence_number: u16::try_from(id).expect("test identifier"),
            entry_id: Some(id),
            subsequence_number: more.then_some(0),
            buffer_overflow: false,
            more_segments: more,
            entries: vec![ReportEntry {
                member_index: 0,
                member_reference: "a".into(),
                encoded_value: vec![0x83, 1, 0],
                reason: InclusionReason::DataChange,
                recorded_at: id,
            }],
        }
    }
    #[test]
    fn capture_schema_refusal_keeps_history_and_budget_for_retry() {
        let mut buffer = Buffered::new(2, 4096);
        buffer.retain(report(1, false), [1; 6]);
        buffer.rewind();
        let before = buffer.bytes;
        buffer.maximum_bytes = before;
        let members = vec![String::from("LD/LLN0$ST$a")];
        assert!(buffer.preserve_schema(&members, [0, 0]).is_err());
        assert_eq!(buffer.bytes, before);
        assert!(buffer.replay_schema().is_none());
        buffer.maximum_bytes = 4096;
        buffer.preserve_schema(&members, [0, 0]).unwrap();
        let charged = buffer.bytes;
        buffer.preserve_schema(&[], [1, 0]).unwrap();
        assert_eq!(buffer.bytes, charged);
        assert_eq!(buffer.replay_schema(), Some((members.as_slice(), [0, 0])));
        assert_eq!(buffer.next(1).unwrap().0.entry_id, Some(1));
    }

    #[test]
    fn cursor_resumes_after_identifier_and_invalid_cursor_rewinds_with_loss() {
        let mut buffer = Buffered::new(8, 4096);
        buffer.retain(report(1, false), [1; 6]);
        buffer.retain(report(2, false), [2; 6]);
        assert!(buffer.seek(1));
        let (next, time) = buffer.next(1).expect("next");
        assert_eq!(next.entry_id, Some(2));
        assert_eq!(time, [2; 6]);
        assert!(buffer.next(1).is_none());
        assert!(!buffer.seek(99));
        let (next, _) = buffer.next(1).expect("rewound");
        assert_eq!(next.entry_id, Some(1));
        assert!(next.buffer_overflow);
    }
    #[test]
    fn eviction_never_keeps_the_tail_of_an_incomplete_entry() {
        let mut buffer = Buffered::new(1, 4096);
        buffer.retain(report(1, true), [1; 6]);
        buffer.retain(report(1, true), [1; 6]);
        buffer.retain(report(1, false), [1; 6]);
        assert!(!buffer.seek(1));
        assert!(buffer.next(1).is_none());
        buffer.retain(report(2, false), [2; 6]);
        assert!(buffer.seek(0));
        assert_eq!(buffer.next(1).expect("next").0.entry_id, Some(2));
    }
    #[test]
    fn replay_cursor_tracks_eviction_and_zero_capacity_does_not_advance() {
        let mut buffer = Buffered::new(2, 4096);
        buffer.retain(report(1, false), [1; 6]);
        buffer.retain(report(2, false), [2; 6]);
        assert!(buffer.seek(1));
        assert!(buffer.next(0).is_none());
        buffer.retain(report(3, false), [3; 6]);
        let next = buffer.next(1).expect("retained cursor").0;
        assert_eq!(next.entry_id, Some(2));
        assert!(next.buffer_overflow);
        assert_eq!(buffer.next(1).expect("new entry").0.entry_id, Some(3));
    }
    #[test]
    fn discarded_replay_preparation_preserves_cursor_metadata_and_overflow() {
        let mut buffer = Buffered::new(2, 4096);
        for id in 1..=3 {
            buffer.retain(report(id, false), [u8::try_from(id).unwrap(); 6]);
        }
        buffer.rewind();
        assert!(buffer.overflow);
        let before = (buffer.replay, buffer.entry_id, buffer.time, buffer.bytes);
        let (first, time, _) = buffer.prepare_next(1).unwrap();
        let (again, again_time, advance) = buffer.prepare_next(1).unwrap();
        assert_eq!(first, again);
        assert_eq!(time, again_time);
        assert_eq!(
            (buffer.replay, buffer.entry_id, buffer.time, buffer.bytes),
            before
        );
        assert!(buffer.overflow);
        assert_eq!(first.entry_id, Some(2));
        assert!(first.buffer_overflow);
        buffer.commit_next(advance);
        assert!(!buffer.overflow);
        assert_eq!(buffer.entry_id, 2);
        assert_eq!(buffer.time, [2; 6]);
        assert_eq!(buffer.entries.len(), 2);
        assert_eq!(buffer.next(1).unwrap().0.entry_id, Some(3));
    }
    #[test]
    fn resegmented_replay_prefix_carries_numbering_into_the_unsent_tail() {
        let mut prefix = report(7, true);
        prefix.entries.push(ReportEntry {
            member_index: 1,
            member_reference: "next".into(),
            encoded_value: vec![0x83, 1, 0],
            reason: InclusionReason::DataChange,
            recorded_at: 7,
        });
        let mut tail = report(7, false);
        tail.subsequence_number = Some(1);
        let mut buffer = Buffered::new(8, 4096);
        buffer.retain(prefix, [7; 6]);
        buffer.rewind();
        assert_eq!(buffer.next(1).unwrap().0.subsequence_number, Some(0));
        let (part, _, admission) = buffer.prepare_next(1).unwrap();
        assert_eq!(part.subsequence_number, Some(1));
        assert!(part.more_segments);
        assert_eq!(buffer.fresh_subsequence(&tail), Some(1));
        buffer.commit_next(admission);
        assert_eq!(buffer.fresh_subsequence(&tail), Some(2));
        assert_eq!(buffer.fresh_subsequence(&report(8, true)), Some(0));
        buffer.retain(tail, [7; 6]);
        buffer.rewind();
        assert_eq!(buffer.next(2).unwrap().0.subsequence_number, Some(0));
        let (last, _) = buffer.next(2).unwrap();
        assert_eq!(last.subsequence_number, Some(1));
        assert!(!last.more_segments);
    }

    #[test]
    fn replay_renumbers_subsegments_across_stored_fragments_and_resets_at_next_entry() {
        let mut head = report(7, true);
        let mut tail = report(7, false);
        tail.subsequence_number = Some(1);
        let member = |index| ReportEntry {
            member_index: index,
            member_reference: alloc::format!("member{index}"),
            encoded_value: vec![0x83, 1, 0],
            reason: InclusionReason::DataChange,
            recorded_at: 7,
        };
        head.entries = (0..3).map(member).collect();
        tail.entries = (3..5).map(member).collect();
        let mut buffer = Buffered::new(8, 4096);
        buffer.retain(head, [7; 6]);
        buffer.retain(tail, [7; 6]);
        buffer.retain(report(8, false), [8; 6]);
        buffer.rewind();

        for (sequence, expected) in [(0, &[0, 1][..]), (1, &[2][..]), (2, &[3, 4][..])] {
            let (part, time, _) = buffer.prepare_next(2).unwrap();
            assert_eq!(buffer.next(2), Some((part.clone(), time)));
            assert_eq!(part.entry_id, Some(7));
            assert_eq!(part.subsequence_number, Some(sequence));
            assert_eq!(part.more_segments, sequence < 2);
            assert_eq!(time, [7; 6]);
            assert!(
                part.entries
                    .iter()
                    .map(|entry| entry.member_index)
                    .eq(expected.iter().copied())
            );
        }
        let (next, time) = buffer.next(2).unwrap();
        assert_eq!(next.entry_id, Some(8));
        assert_eq!(next.subsequence_number, None);
        assert_eq!(time, [8; 6]);
        assert!(buffer.seek(7));
        assert_eq!(buffer.next(2).unwrap().0, next);
    }

    #[test]
    fn small_replay_segments_preserve_complete_retained_record_and_original_identity() {
        let mut value = report(7, false);
        value.entries = (0..2048)
            .map(|i| ReportEntry {
                member_index: i,
                member_reference: alloc::format!("member{i}"),
                encoded_value: vec![0x83, 1, 0],
                reason: InclusionReason::DataChange,
                recorded_at: 7,
            })
            .collect();
        let mut buffer = Buffered::new(8, 4 * 1024 * 1024);
        buffer.retain(value, [7; 6]);
        buffer.rewind();
        for i in 0..2048 {
            assert!(buffer.next(0).is_none());
            let (part, time) = buffer.next(1).unwrap();
            assert_eq!(part.entry_id, Some(7));
            assert_eq!(part.sequence_number, 7);
            assert_eq!(time, [7; 6]);
            assert_eq!(part.subsequence_number, Some(u16::try_from(i).unwrap()));
            assert_eq!(part.more_segments, i < 2047);
            assert_eq!(part.entries.len(), 1);
            assert_eq!(part.entries[0].member_index, i);
            assert_eq!(buffer.entries[0].report.entries.len(), 2048);
        }
        assert!(buffer.next(1).is_none());
        assert_eq!(buffer.entries.len(), 1);
        buffer.rewind();
        assert_eq!(buffer.next(1).unwrap().0.entries[0].member_index, 0);
    }
}
