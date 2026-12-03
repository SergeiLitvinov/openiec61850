//! Exclusive multi-journal staging before a single model/report/control commit.
use super::{
    CallerMmsCandidateReportError, CallerMmsEventTrigger, CallerMmsEventWorkspace,
    CallerMmsLogControl, CallerMmsLogControlError, CallerMmsLogEventTarget, CallerMmsPreparedWrite,
    CallerMmsReportEventTarget, CallerMmsReportRuntimeError, CallerMmsReportSampleError,
    TriggerOptions,
};
use crate::{
    journal::CallerJournalPreparedAppend,
    server::{CallerMmsLoggedWriteError, CallerMmsPublicationError, CallerMmsReportEventStaging},
    variable_access::VariableAccessError,
};

/// Temporary exclusive log admission slot. Initialize caller scratch with None; every slot is
/// cleared on success or refusal, releasing all original owners. Unpublished spare bytes may change.
/// It cannot be constructed outside this module or committed independently of the model transaction.
pub struct CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory> {
    control: &'work mut CallerMmsLogControl,
    journal: Option<CallerJournalPreparedAppend<'work, 'name, 'slots, 'memory>>,
    entries: u64,
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    /// Admit several independent original LCB/journal destinations and RCB windows before
    /// publishing any retained state. Each enabled triggered LCB records the same final original
    /// Write parents with its own explicit labels/ID/time. Disabled/equal destinations validate
    /// their bindings and clock but do not require journal capacity or entry metadata.
    /// Safe exclusive borrows enforce distinct controls, journals and workspace. No allocation,
    /// application callback or I/O occurs. A late refusal preserves every retained participant.
    /// Scratch must contain None on entry; only the first logs.len() slots participate.
    /// Returns selected RCB member events, preserving the single-log API's return contract.
    /// # Errors
    /// Short/occupied scratch, original binding/projection/time/counter, history or RCB refusal.
    /// # Panics
    /// Only if private exclusive preflight/commit invariants are violated.
    pub fn stage_report_events_lcbs<'work, 'name, 'slots, 'memory>(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        logs: &'work mut [CallerMmsLogEventTarget<'_, 'name, 'slots, 'memory, '_, '_, '_>],
        scratch: &mut [Option<CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>>],
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        if scratch.len() < logs.len() || scratch[..logs.len()].iter().any(Option::is_some) {
            return Err(CallerMmsReportRuntimeError::Log(
                CallerMmsLogControlError::Configuration,
            ));
        }
        let slots = &mut scratch[..logs.len()];
        let result = prepare(&self, now, targets, logs, slots);
        let selected = match result {
            Ok(selected) => selected,
            Err(error) => {
                for slot in slots {
                    *slot = None;
                }
                return Err(error);
            }
        };
        for slot in slots {
            let pending = slot.take().expect("all original destinations admitted");
            if let Some(journal) = pending.journal {
                journal.commit();
            }
            pending.control.entries = pending.entries;
            pending.control.last_now = Some(now);
        }
        self.commit();
        for target in targets {
            target.commit(now);
        }
        Ok(selected)
    }
}

fn prepare<'work, 'name, 'slots, 'memory>(
    prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    now: u64,
    targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
    logs: &'work mut [CallerMmsLogEventTarget<'_, 'name, 'slots, 'memory, '_, '_, '_>],
    slots: &mut [Option<CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>>],
) -> Result<usize, CallerMmsReportRuntimeError> {
    for (log, slot) in logs.iter_mut().zip(slots.iter_mut()) {
        let control = &mut *log.control;
        let (entries, count) = prepare_control(prepared, now, control, &mut log.staging)?;
        let journal = if count != 0 {
            let record = log.record.ok_or(CallerMmsReportRuntimeError::Log(
                CallerMmsLogControlError::MissingRecord,
            ))?;
            Some(
                prepared
                    .prepare_log_with_reasons(
                        log.journal,
                        record,
                        control
                            .change_reason
                            .then_some(&log.staging.members[..count]),
                    )
                    .map_err(publication_error)?,
            )
        } else {
            None
        };
        *slot = Some(CallerMmsPreparedLogEvent {
            control,
            journal,
            entries,
        });
    }
    prepare_reports(prepared, now, targets)
}
pub(super) fn prepare_reports(
    prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    now: u64,
    targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
) -> Result<usize, CallerMmsReportRuntimeError> {
    let mut selected = 0usize;
    for target in targets.iter_mut() {
        selected = selected.checked_add(target.prepare(now, prepared)?).ok_or(
            CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Plan(
                "aggregate event count overflow",
            )),
        )?;
    }
    Ok(selected)
}

pub(super) fn prepare_control(
    prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    now: u64,
    control: &CallerMmsLogControl,
    staging: &mut CallerMmsReportEventStaging<'_, '_, '_>,
) -> Result<(u64, usize), CallerMmsReportRuntimeError> {
    control
        .validate_time(now)
        .map_err(CallerMmsReportRuntimeError::Log)?;
    if staging
        .bindings
        .iter()
        .any(|b| b.member.index >= control.members)
    {
        return Err(CallerMmsReportRuntimeError::Log(
            CallerMmsLogControlError::Configuration,
        ));
    }
    let enabled = if control.enabled {
        control.triggers
    } else {
        TriggerOptions::default()
    };
    let count = prepared
        .collect_candidate_events(
            staging.bindings,
            enabled,
            CallerMmsEventTrigger::Changes,
            staging.projection,
            CallerMmsEventWorkspace {
                members: &mut *staging.members,
                previous: &mut *staging.previous,
                candidate: &mut *staging.candidate,
            },
        )
        .map_err(CallerMmsReportRuntimeError::Events)?;
    let entries = control.entries.checked_add(u64::from(count != 0)).ok_or(
        CallerMmsReportRuntimeError::Log(CallerMmsLogControlError::Counter),
    )?;
    Ok((entries, count))
}
pub(super) fn publication_error(error: CallerMmsPublicationError) -> CallerMmsReportRuntimeError {
    CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Changes(
        CallerMmsCandidateReportError::Publication(error),
    ))
}
pub(super) fn journal_error(error: VariableAccessError) -> CallerMmsReportRuntimeError {
    publication_error(CallerMmsPublicationError::Journal(
        CallerMmsLoggedWriteError::Journal(error),
    ))
}
