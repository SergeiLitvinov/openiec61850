//! Unique original journals, each shared by any number of distinct original producers.
use super::{
    CallerMmsLogControlError, CallerMmsPreparedLogControl, CallerMmsPreparedWrite,
    CallerMmsReportEventTarget, CallerMmsReportRuntimeError, CallerMmsSharedLogEventTarget, group,
};
use crate::journal::{CallerJournalAppendState, CallerJournalPreparedBatch, CallerJournalStore};
use crate::server::{
    CallerMmsBoundDataSet, CallerMmsLcbBinding, CallerMmsReportProvenanceError as ProvenanceError,
};

/// Expected original named source and current engineering for a routed LCB.
#[derive(Clone, Copy)]
pub struct CallerMmsRoutedLogSource<'data, 'binding> {
    /// Generation-bound DataSet resolved under the current association.
    pub dataset: CallerMmsBoundDataSet<'data>,
    /// Current configured LCB references, including the original journal name.
    pub binding: CallerMmsLcbBinding<'binding>,
}

/// One original journal and explicit reservation metadata for its routed producers.
pub struct CallerMmsLogJournalDestination<'work, 'name, 'slots, 'memory> {
    /// Original store, supplied once; safe borrows prevent duplicate mutable stores.
    pub journal: &'work mut CallerJournalStore<'name, 'slots, 'memory>,
    /// None slots for possible entries; no-event producers consume no slot.
    pub pending: &'work mut [Option<CallerJournalAppendState>],
}
/// One producer with its exact engineering-resolved journal position.
pub struct CallerMmsRoutedLogEventTarget<'work, 'binding, 'memory, 'record> {
    /// Index in the unique destination slice. Unknown indices never fall back.
    pub destination: usize,
    /// Original control, event plan and explicit record metadata.
    pub producer: CallerMmsSharedLogEventTarget<'work, 'binding, 'memory, 'record>,
}
/// Admission gates, initialized None and cleared on admitted transaction return.
/// Keep journal gates in an inner scope: their Drop type carries exclusive store lifetimes.
pub struct CallerMmsRoutedLogPending<'work, 'control, 'journal, 'name, 'slots, 'memory> {
    /// One gate per original producer, independent of journal count.
    pub controls: &'work mut [Option<CallerMmsPreparedLogControl<'control>>],
    /// One exclusive batch gate per original journal, independent of producer count.
    pub journals: &'work mut [Option<
        CallerJournalPreparedBatch<'journal, 'journal, 'name, 'slots, 'memory>,
    >],
}
/// Complete protected publication inputs for shared and independent original journals.
/// Temporary gate storage is borrowed independently from retained control/journal owners.
/// Local gate arrays can therefore be inspected/reused after dispatch returns, without tying
/// their own borrow to the drop lifetime of a journal reservation stored inside them.
pub struct CallerMmsRoutedLogGroup<
    'work,
    'control,
    'journal,
    'data,
    'name,
    'slots,
    'memory,
    'binding,
    'events,
    'record,
> {
    /// Distinct journals and reservation scratch.
    pub destinations:
        &'journal mut [CallerMmsLogJournalDestination<'data, 'name, 'slots, 'memory>],
    /// Distinct producers with resolved destination positions.
    pub logs: &'control mut [CallerMmsRoutedLogEventTarget<'data, 'binding, 'events, 'record>],
    /// Explicit control and journal admission gates.
    pub pending: CallerMmsRoutedLogPending<'work, 'control, 'journal, 'name, 'slots, 'memory>,
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    #[allow(
        clippy::too_many_arguments,
        reason = "Original named source, report, routed history and physical admission loans"
    )]
    pub(in crate::server) fn stage_installed_named_routed_logs_admitted<
        'control,
        'journal,
        'name,
        'slots,
        'memory,
        'dataset,
        'log_data,
        'log_binding,
        E: From<CallerMmsReportRuntimeError>,
    >(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                crate::server::CallerMmsBoundDataSet<'dataset>,
                crate::server::CallerNamedListBindingError,
            >,
        >,
        log_sources: Option<
            impl ExactSizeIterator<
                Item = Result<
                    CallerMmsRoutedLogSource<'log_data, 'log_binding>,
                    crate::server::CallerNamedListBindingError,
                >,
            >,
        >,
        journals: &'journal mut [CallerMmsLogJournalDestination<'_, 'name, 'slots, 'memory>],
        logs: &'control mut [CallerMmsRoutedLogEventTarget<'_, '_, '_, '_>],
        pending: CallerMmsRoutedLogPending<'_, 'control, 'journal, 'name, 'slots, 'memory>,
        admit: impl FnOnce() -> Result<(), E>,
    ) -> Result<usize, E> {
        let result = (|| {
            if targets.len() != sources.len() {
                return Err(CallerMmsReportRuntimeError::Provenance(
                    crate::server::CallerMmsReportProvenanceError::Targets {
                        targets: targets.len(),
                        sources: sources.len(),
                    },
                )
                .into());
            }
            let require_complete_footprint = log_sources.is_some();
            for (target, source) in targets.iter_mut().zip(sources) {
                let source = source.map_err(|error| {
                    CallerMmsReportRuntimeError::Provenance(
                        crate::server::CallerMmsReportProvenanceError::Dataset(error),
                    )
                })?;
                target.validate_installed_named_source(
                    &self,
                    source,
                    require_complete_footprint,
                )?;
            }
            if let Some(sources) = log_sources {
                self.validate_routed_log_sources(journals, logs, sources)
                    .map_err(CallerMmsReportRuntimeError::Provenance)?;
            }
            self.stage_routed_logs_admitted(now, targets, journals, logs, pending, admit)
        })();
        for target in targets {
            target.clear_source();
        }
        result
    }

    fn validate_routed_log_sources<'data, 'binding>(
        &self,
        journals: &[CallerMmsLogJournalDestination<'_, '_, '_, '_>],
        logs: &[CallerMmsRoutedLogEventTarget<'_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                CallerMmsRoutedLogSource<'data, 'binding>,
                crate::server::CallerNamedListBindingError,
            >,
        >,
    ) -> Result<(), ProvenanceError> {
        if logs.len() != sources.len() {
            return Err(ProvenanceError::Targets {
                targets: logs.len(),
                sources: sources.len(),
            });
        }
        for (log, source) in logs.iter().zip(sources) {
            let source = source.map_err(ProvenanceError::Dataset)?;
            let journal = journals
                .get(log.destination)
                .ok_or(ProvenanceError::Dataset(
                    crate::server::CallerNamedListBindingError::Journal,
                ))?;
            source
                .dataset
                .validate_lcb(source.binding, log.producer.control, journal.journal)
                .map_err(ProvenanceError::Dataset)?;
            self.validate_complete_activation_footprint(source.dataset, &log.producer.staging)?;
        }
        Ok(())
    }

    pub(in crate::server) fn validate_complete_activation_footprint(
        &self,
        dataset: CallerMmsBoundDataSet<'_>,
        staging: &crate::server::CallerMmsReportEventStaging<'_, '_, '_>,
    ) -> Result<(), ProvenanceError> {
        let members = dataset.list().definition.variables;
        let assignments = self.original_variables();
        let work = assignments
            .len()
            .checked_add(1)
            .and_then(|per_member| members.len().checked_mul(per_member))
            .ok_or(ProvenanceError::Work)?;
        if work > staging.projection.max_projection_work {
            return Err(ProvenanceError::Work);
        }
        let mut bindings = staging.bindings.iter();
        for (member, definition) in members.iter().enumerate() {
            self.validate_source_projection(definition, staging.projection)
                .map_err(|error| ProvenanceError::Projection { member, error })?;
            let Some(source) = assignments
                .iter()
                .position(|assignment| assignment.name == definition.name)
            else {
                continue;
            };
            if !bindings.next().is_some_and(|event| {
                event.member.index == member
                    && event.member.source == source
                    && event.member.selection == definition.alternate_access
                    && event.updated
            }) {
                return Err(ProvenanceError::Member { member });
            }
        }
        if let Some(extra) = bindings.next() {
            return Err(ProvenanceError::Member {
                member: extra.member.index,
            });
        }
        Ok(())
    }
    /// Reserve all selected entries in every journal before publishing any history, control,
    /// model or RCB state. Producer order defines append order within each destination. IDs/keys
    /// are global per journal, while independent journals may reuse IDs. Any route, projection,
    /// history or report refusal aborts every reservation and control gate. No allocation,
    /// callback, eviction or I/O occurs during preparation/commit.
    /// # Errors
    /// Unknown route, short/occupied gates, original producer/clock/counter, journal or RCB refusal.
    /// # Panics
    /// Only if private exclusive admission/commit invariants are violated.
    pub fn stage_report_events_routed_logs<'control, 'journal, 'name, 'slots, 'memory>(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journals: &'journal mut [CallerMmsLogJournalDestination<'_, 'name, 'slots, 'memory>],
        logs: &'control mut [CallerMmsRoutedLogEventTarget<'_, '_, '_, '_>],
        pending: CallerMmsRoutedLogPending<'_, 'control, 'journal, 'name, 'slots, 'memory>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_routed_logs_admitted(now, targets, journals, logs, pending, || Ok(()))
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original owners and final physical admission stay explicit"
    )]
    pub(in crate::server) fn stage_routed_logs_admitted<
        'control,
        'journal,
        'name,
        'slots,
        'memory,
        E: From<CallerMmsReportRuntimeError>,
    >(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journals: &'journal mut [CallerMmsLogJournalDestination<'_, 'name, 'slots, 'memory>],
        logs: &'control mut [CallerMmsRoutedLogEventTarget<'_, '_, '_, '_>],
        pending: CallerMmsRoutedLogPending<'_, 'control, 'journal, 'name, 'slots, 'memory>,
        admit: impl FnOnce() -> Result<(), E>,
    ) -> Result<usize, E> {
        let CallerMmsRoutedLogPending {
            controls,
            journals: batches,
        } = pending;
        if controls.len() < logs.len()
            || batches.len() < journals.len()
            || controls[..logs.len()].iter().any(Option::is_some)
            || batches[..journals.len()].iter().any(Option::is_some)
            || logs.iter().any(|log| log.destination >= journals.len())
        {
            return Err(configuration().into());
        }
        let controls = &mut controls[..logs.len()];
        let batches = &mut batches[..journals.len()];
        let result = prepare(
            &self,
            now,
            targets,
            journals,
            logs,
            CallerMmsRoutedLogPending {
                controls,
                journals: batches,
            },
        );
        let selected = match result {
            Ok(selected) => selected,
            Err(error) => {
                batches.fill_with(|| None);
                controls.fill_with(|| None);
                return Err(error.into());
            }
        };
        if let Err(error) = admit() {
            batches.fill_with(|| None);
            controls.fill_with(|| None);
            return Err(error);
        }
        for batch in batches {
            batch
                .take()
                .expect("every original journal admitted")
                .commit();
        }
        for pending in controls {
            let pending = pending.take().expect("every routed producer admitted");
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
fn configuration() -> CallerMmsReportRuntimeError {
    CallerMmsReportRuntimeError::Log(CallerMmsLogControlError::Configuration)
}
fn prepare<'control, 'journal, 'name, 'slots, 'memory>(
    prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    now: u64,
    targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
    journals: &'journal mut [CallerMmsLogJournalDestination<'_, 'name, 'slots, 'memory>],
    logs: &'control mut [CallerMmsRoutedLogEventTarget<'_, '_, '_, '_>],
    pending: CallerMmsRoutedLogPending<'_, 'control, 'journal, 'name, 'slots, 'memory>,
) -> Result<usize, CallerMmsReportRuntimeError> {
    let CallerMmsRoutedLogPending {
        controls,
        journals: batches,
    } = pending;
    for (destination, batch) in journals.iter_mut().zip(batches.iter_mut()) {
        *batch = Some(
            destination
                .journal
                .prepare_batch(destination.pending)
                .map_err(group::journal_error)?,
        );
    }
    for (log, pending) in logs.iter_mut().zip(controls.iter_mut()) {
        let producer = &mut log.producer;
        let (entries, count) =
            group::prepare_control(prepared, now, producer.control, &mut producer.staging)?;
        if count != 0 {
            let record = producer.record.ok_or(CallerMmsReportRuntimeError::Log(
                CallerMmsLogControlError::MissingRecord,
            ))?;
            prepared
                .stage_log(
                    batches[log.destination]
                        .as_mut()
                        .ok_or_else(configuration)?,
                    record,
                    producer
                        .control
                        .change_reason
                        .then_some(&producer.staging.members[..count]),
                )
                .map_err(group::publication_error)?;
        }
        *pending = Some(CallerMmsPreparedLogControl {
            control: &mut *producer.control,
            entries,
        });
    }
    group::prepare_reports(prepared, now, targets)
}
