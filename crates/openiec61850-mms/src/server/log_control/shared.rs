//! Several original LCB producers reserve one original journal before any retained commit.
use super::{
    CallerMmsJournalRecord, CallerMmsLogControl, CallerMmsLogControlError, CallerMmsPreparedWrite,
    CallerMmsReportEventStaging, CallerMmsReportEventTarget, CallerMmsReportRuntimeError, group,
};
use crate::journal::{CallerJournalAppendState, CallerJournalStore};

/// A distinct original producer; its shared journal is supplied once for the complete group.
pub struct CallerMmsSharedLogEventTarget<'work, 'binding, 'memory, 'record> {
    /// Original exclusive LCB, independent of other producers' counters and scheduling.
    pub control: &'work mut CallerMmsLogControl,
    /// Actual event declarations, projection and explicit reusable buffers for this producer.
    pub staging: CallerMmsReportEventStaging<'work, 'binding, 'memory>,
    /// Required only if this producer emits an entry. IDs/keys share the journal's global order.
    pub record: Option<CallerMmsJournalRecord<'record>>,
}
/// Opaque commit gate. Caller slots start/end None; no request pointer is retained.
pub struct CallerMmsPreparedLogControl<'work> {
    pub(super) control: &'work mut CallerMmsLogControl,
    pub(super) entries: u64,
}
/// Caller-owned destination and scratch for several producers sharing one protected history.
pub struct CallerMmsSharedLogGroup<'work, 'name, 'slots, 'memory, 'binding, 'events, 'record> {
    /// Original journal, borrowed once for the complete transaction.
    pub journal: &'work mut CallerJournalStore<'name, 'slots, 'memory>,
    /// Distinct controls and actual producer plans in journal append order.
    pub logs: &'work mut [CallerMmsSharedLogEventTarget<'work, 'binding, 'events, 'record>],
    /// One None commit gate per producer; participating scratch is cleared after admission/abort.
    pub pending: &'work mut [Option<CallerMmsPreparedLogControl<'work>>],
    /// One None journal reservation slot per producer; unused caller tail is not touched.
    pub journal_pending: &'work mut [Option<CallerJournalAppendState>],
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    /// Atomically admit multiple LCB producers into one shared original journal, together with
    /// the original model and RCB windows. Producer slice order defines journal append order.
    /// All selected IDs must be distinct and occurrence keys nondecreasing across that order.
    /// Disabled/no-event producers observe the successful clock but reserve no journal slot.
    /// A late producer/history/RCB refusal publishes none of the model, histories or counters.
    /// Spare bytes/projection scratch may change; participating pending slots are cleared.
    /// No allocator, callback, driver I/O or shared mutable journal alias is introduced.
    /// # Errors
    /// Short/occupied scratch or original control/projection/counter, aggregate journal or RCB refusal.
    /// # Panics
    /// Only if private exclusive preparation/commit invariants are violated.
    pub fn stage_report_events_shared_log<'work>(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        logs: &'work mut [CallerMmsSharedLogEventTarget<'_, '_, '_, '_>],
        pending: &mut [Option<CallerMmsPreparedLogControl<'work>>],
        journal_pending: &mut [Option<CallerJournalAppendState>],
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        if pending.len() < logs.len()
            || journal_pending.len() < logs.len()
            || pending[..logs.len()].iter().any(Option::is_some)
        {
            return Err(CallerMmsReportRuntimeError::Log(
                CallerMmsLogControlError::Configuration,
            ));
        }
        let slots = &mut pending[..logs.len()];
        let result = prepare_shared(&self, now, targets, journal, logs, slots, journal_pending);
        let selected = match result {
            Ok(selected) => selected,
            Err(error) => {
                slots.fill_with(|| None);
                return Err(error);
            }
        };
        for slot in slots {
            let staged = slot.take().expect("all original shared producers admitted");
            staged.control.entries = staged.entries;
            staged.control.last_now = Some(now);
        }
        self.commit();
        for target in targets {
            target.commit(now);
        }
        Ok(selected)
    }
}

fn prepare_shared<'work>(
    prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    now: u64,
    targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
    journal: &mut CallerJournalStore<'_, '_, '_>,
    logs: &'work mut [CallerMmsSharedLogEventTarget<'_, '_, '_, '_>],
    slots: &mut [Option<CallerMmsPreparedLogControl<'work>>],
    journal_pending: &mut [Option<CallerJournalAppendState>],
) -> Result<usize, CallerMmsReportRuntimeError> {
    let mut batch = journal
        .prepare_batch(&mut journal_pending[..logs.len()])
        .map_err(group::journal_error)?;
    for (log, slot) in logs.iter_mut().zip(slots.iter_mut()) {
        let (entries, count) =
            group::prepare_control(prepared, now, log.control, &mut log.staging)?;
        if count != 0 {
            let record = log.record.ok_or(CallerMmsReportRuntimeError::Log(
                CallerMmsLogControlError::MissingRecord,
            ))?;
            prepared
                .stage_log(
                    &mut batch,
                    record,
                    log.control
                        .change_reason
                        .then_some(&log.staging.members[..count]),
                )
                .map_err(group::publication_error)?;
        }
        *slot = Some(CallerMmsPreparedLogControl {
            control: &mut *log.control,
            entries,
        });
    }
    let selected = group::prepare_reports(prepared, now, targets)?;
    batch.commit();
    Ok(selected)
}
