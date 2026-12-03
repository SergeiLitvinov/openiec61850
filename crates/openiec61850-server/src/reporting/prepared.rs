//! Read-only segment preparation and queue-admission deltas. No history/event snapshot.
use super::{
    ActiveReport, BTreeSet, InclusionReason, PendingEvent, Report, ReportClass, ReportEngine,
    ReportEntry, ReportError, Shared, Vec, VecDeque,
};

/// Private to a hosted engine: one validated frame can await local queue admission.
#[derive(Clone, Copy, Debug)]
pub(super) struct Admission {
    selected_end: u64,
    active: Option<ActiveReport>,
    sequence: u16,
    entry_id: u64,
    new_logical: bool,
    saved_emit: Option<u64>,
    pub(super) protect_segments: bool,
    post_overflow: bool,
}

/// Captures only a due integrity snapshot and the selected segment. Existing queue
/// entries and current values are borrowed; queue occupancy does not affect allocation.
pub(crate) struct PreparedPoll {
    pub(crate) report: Option<Report>,
    dropped: usize,
    snapshot: VecDeque<PendingEvent>,
    pending_bytes: usize,
    next_ordinal: u64,
    next_emit: Option<u64>,
    next_integrity: Option<u64>,
    overflow: bool,
    admission: Option<Admission>,
}
impl PreparedPoll {
    pub(crate) fn projected_attributes(&self, engine: &ReportEngine) -> (u16, bool) {
        self.admission
            .map_or((engine.sequence_number, self.overflow), |p| {
                (
                    p.sequence,
                    if p.new_logical { false } else { self.overflow },
                )
            })
    }
}

impl ReportEngine {
    pub(crate) fn prepare_poll(
        &self,
        now: u64,
        maximum: usize,
    ) -> Result<PreparedPoll, ReportError> {
        if maximum == 0 {
            return Err(ReportError::InvalidLimits);
        }
        if self.prepared.is_some() {
            return Err(ReportError::SegmentActive);
        }
        let mut plan = PreparedPoll {
            report: None,
            dropped: 0,
            snapshot: VecDeque::new(),
            pending_bytes: self.pending_bytes,
            next_ordinal: self.next_event_ordinal,
            next_emit: self.next_emit,
            next_integrity: self.next_integrity,
            overflow: self.overflow,
            admission: None,
        };
        if !self.enabled {
            return Ok(plan);
        }
        if self.next_integrity.is_some_and(|deadline| now >= deadline) {
            plan.next_integrity = self.integrity_deadline(now)?;
            if self.config.triggers.includes(InclusionReason::Integrity) {
                self.prepare_integrity(now, &mut plan)?;
            }
        }
        let length = self.pending.len() - plan.dropped + plan.snapshot.len();
        let new_logical = self.active_report.is_none();
        let saved_emit = plan.next_emit;
        let Some((active, next_entry_id)) = self.prepare_active(&mut plan, now, maximum)? else {
            return Ok(plan);
        };
        let count = active
            .remaining
            .min(self.limits.max_report_entries)
            .min(maximum);
        if count == 0 || active.remaining > length {
            return Err(ReportError::QueueLimit);
        }
        let mut entries = Vec::with_capacity(count);
        let mut selected_end = 0;
        for event in self
            .pending
            .range(plan.dropped..)
            .chain(plan.snapshot.iter())
            .take(count)
        {
            selected_end = event.ordinal;
            entries.push(ReportEntry {
                member_index: event.member_index,
                member_reference: self.members[event.member_index].clone(),
                encoded_value: event.encoded_value.to_vec(),
                reason: event.reason,
                recorded_at: event.recorded_at,
            });
        }
        let remaining = active.remaining - count;
        plan.report = Some(Report {
            report_id: self.config.report_id.clone(),
            data_set: self.config.data_set.clone(),
            configuration_revision: self.config.configuration_revision,
            sequence_number: active.sequence_number,
            entry_id: active.entry_id,
            subsequence_number: active.segmented.then_some(active.subsequence_number),
            buffer_overflow: active.overflow,
            more_segments: remaining != 0,
            entries,
        });
        plan.admission = Some(Admission {
            selected_end,
            active: (remaining != 0).then_some(ActiveReport {
                remaining,
                subsequence_number: active.subsequence_number.wrapping_add(1),
                ..active
            }),
            sequence: if remaining == 0 {
                self.sequence_number.wrapping_add(1)
            } else {
                self.sequence_number
            },
            entry_id: next_entry_id,
            new_logical,
            saved_emit,
            protect_segments: remaining != 0,
            post_overflow: false,
        });
        Ok(plan)
    }

    fn prepare_active(
        &self,
        plan: &mut PreparedPoll,
        now: u64,
        maximum: usize,
    ) -> Result<Option<(ActiveReport, u64)>, ReportError> {
        if let Some(active) = self.active_report {
            return Ok(Some((active, self.next_entry_id)));
        }
        let length = self.pending.len() - plan.dropped + plan.snapshot.len();
        if length == 0 || plan.next_emit.is_none_or(|deadline| now < deadline) {
            return Ok(None);
        }
        if self.config.class == ReportClass::Buffered && self.next_entry_id == 0 {
            return Err(ReportError::QueueLimit);
        }
        let entry_id = (self.config.class == ReportClass::Buffered).then_some(self.next_entry_id);
        let next_entry_id =
            entry_id.map_or(self.next_entry_id, |id| id.checked_add(1).unwrap_or(0));
        let mut seen = BTreeSet::new();
        let logical_count = self
            .pending
            .range(plan.dropped..)
            .chain(plan.snapshot.iter())
            .take_while(|event| seen.insert(event.member_index))
            .count();
        plan.next_emit = (logical_count < length).then_some(now);
        Ok(Some((
            ActiveReport {
                remaining: logical_count,
                sequence_number: self.sequence_number,
                entry_id,
                subsequence_number: 0,
                segmented: logical_count > self.limits.max_report_entries.min(maximum),
                overflow: plan.overflow,
            },
            next_entry_id,
        )))
    }

    fn prepare_integrity(&self, now: u64, plan: &mut PreparedPoll) -> Result<(), ReportError> {
        // Match snapshot admission as one bounded operation for URCBs, including
        // the all-values count/byte preflight before admitting any snapshot entry.
        if self.config.class == ReportClass::Unbuffered {
            let count = self.current_values.iter().filter(|v| v.is_some()).count();
            let bytes = self
                .current_values
                .iter()
                .flatten()
                .try_fold(0usize, |n, v| n.checked_add(v.len()));
            if self.pending.len().saturating_add(count) > self.limits.max_pending_events
                || self
                    .pending_bytes
                    .saturating_add(bytes.unwrap_or(usize::MAX))
                    > self.limits.max_pending_bytes
            {
                return Err(ReportError::QueueLimit);
            }
        }
        for (member_index, value) in self.current_values.iter().enumerate() {
            let Some(value) = value else { continue };
            if value.len() > self.limits.max_pending_bytes {
                return Err(ReportError::QueueLimit);
            }
            let next_emit = match plan.next_emit {
                Some(deadline) => Some(deadline),
                None => Some(
                    now.checked_add(self.config.buffer_time)
                        .ok_or(ReportError::TimeOverflow)?,
                ),
            };
            let mut dropped_new = false;
            while self.pending.len() - plan.dropped + plan.snapshot.len()
                >= self.limits.max_pending_events
                || plan.pending_bytes.saturating_add(value.len()) > self.limits.max_pending_bytes
            {
                plan.overflow = true;
                if self.active_report.is_some() {
                    dropped_new = true;
                    break;
                }
                let size = if let Some(event) = self.pending.get(plan.dropped) {
                    plan.dropped += 1;
                    event.encoded_value.len()
                } else {
                    plan.snapshot
                        .pop_front()
                        .ok_or(ReportError::QueueLimit)?
                        .encoded_value
                        .len()
                };
                plan.pending_bytes -= size;
            }
            if dropped_new {
                continue;
            }
            let ordinal = plan.next_ordinal;
            plan.next_ordinal = ordinal.checked_add(1).ok_or(ReportError::QueueLimit)?;
            plan.snapshot.push_back(PendingEvent {
                ordinal,
                member_index,
                encoded_value: Shared::from(value.as_slice()),
                reason: InclusionReason::Integrity,
                recorded_at: now,
            });
            plan.pending_bytes += value.len();
            plan.next_emit = next_emit;
        }
        Ok(())
    }

    /// Install scheduling/snapshot work only after encoding and byte admission succeed.
    /// Sequence/EntryID and consumption remain deferred to local transmit-queue admission.
    pub(crate) fn stage_prepared(&mut self, plan: PreparedPoll) {
        for _ in 0..plan.dropped {
            self.pending.pop_front();
        }
        self.pending.extend(plan.snapshot);
        self.pending_bytes = plan.pending_bytes;
        self.next_event_ordinal = plan.next_ordinal;
        self.next_emit = plan.next_emit;
        self.next_integrity = plan.next_integrity;
        self.overflow = plan.overflow;
        self.prepared = plan.admission;
    }

    pub(crate) fn admit_prepared(&mut self) {
        let Some(admission) = self.prepared.take() else {
            return;
        };
        while self
            .pending
            .front()
            .is_some_and(|event| event.ordinal <= admission.selected_end)
        {
            if let Some(event) = self.pending.pop_front() {
                self.pending_bytes -= event.encoded_value.len();
            }
        }
        self.active_report = admission.active;
        self.sequence_number = admission.sequence;
        self.next_entry_id = admission.entry_id;
        if admission.new_logical {
            self.overflow = admission.post_overflow;
        }
    }

    pub(super) fn cancel_preparation(&mut self) {
        if let Some(admission) = self.prepared.take() {
            self.next_emit = match (admission.saved_emit, self.next_emit) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (saved, current) => saved.or(current),
            };
        }
    }

    pub(super) fn note_overflow(&mut self) {
        self.overflow = true;
        if let Some(admission) = &mut self.prepared {
            admission.post_overflow = true;
        }
    }
}

#[cfg(test)]
mod tests;
