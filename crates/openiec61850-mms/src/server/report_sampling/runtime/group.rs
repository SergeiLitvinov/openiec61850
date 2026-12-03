//! Whole-model transaction admission across original RCB windows and optional history.
use super::super::changes::ProjectedChanges;
use super::{CallerMmsReportEventStaging, CallerMmsReportRuntime, CallerMmsReportRuntimeError};
use crate::{
    journal::CallerJournalStore,
    server::{
        CallerMmsCandidateReportError, CallerMmsEventTrigger, CallerMmsEventWorkspace,
        CallerMmsJournalRecord, CallerMmsPreparedWrite, CallerMmsReportSampleError,
    },
};
/// One distinct original RCB and exclusive temporary workspace in an atomic process transaction.
/// Safe runtime borrows enforce distinctness; construction does not observe time.
pub struct CallerMmsReportEventTarget<'target, 'slots, 'name, 'memory, 'work, 'binding, 'value> {
    service_binding: Option<crate::server::CallerMmsRcbBinding<'target>>,
    provenance: Option<super::super::CallerMmsReportProvenance>,
    runtime: &'target mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    staging: CallerMmsReportEventStaging<'work, 'binding, 'value>,
    selected: usize,
}
impl<'t, 's, 'n, 'm, 'w, 'b, 'v> CallerMmsReportEventTarget<'t, 's, 'n, 'm, 'w, 'b, 'v> {
    /// Bind a distinct original stream and exclusive scratch without changing retained state.
    pub fn new(
        runtime: &'t mut CallerMmsReportRuntime<'s, 'n, 'm>,
        staging: CallerMmsReportEventStaging<'w, 'b, 'v>,
    ) -> Self {
        Self {
            service_binding: None,
            provenance: None,
            runtime,
            staging,
            selected: 0,
        }
    }
    pub(in crate::server) fn with_service_binding(
        mut self,
        binding: crate::server::CallerMmsRcbBinding<'t>,
    ) -> Self {
        self.service_binding = Some(binding);
        self
    }
    pub(in crate::server) fn validate_installed_named_source(
        &mut self,
        prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        dataset: crate::server::CallerMmsBoundDataSet<'_>,
        require_complete_footprint: bool,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        let binding = self
            .service_binding
            .ok_or(CallerMmsReportRuntimeError::Provenance(
                crate::server::CallerMmsReportProvenanceError::ServiceBinding,
            ))?;
        self.provenance = Some(
            self.validate_named_source_with_footprint(
                prepared,
                dataset,
                binding,
                require_complete_footprint,
            )
            .map_err(CallerMmsReportRuntimeError::Provenance)?,
        );
        Ok(())
    }
    pub(in crate::server) fn clear_source(&mut self) {
        self.provenance = None;
    }
    pub(in crate::server) fn validate_named_source(
        &self,
        prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        dataset: crate::server::CallerMmsBoundDataSet<'_>,
        binding: crate::server::CallerMmsRcbBinding<'_>,
    ) -> Result<super::super::CallerMmsReportProvenance, super::super::CallerMmsReportProvenanceError>
    {
        self.validate_named_source_with_footprint(prepared, dataset, binding, false)
    }
    fn validate_named_source_with_footprint(
        &self,
        prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        dataset: crate::server::CallerMmsBoundDataSet<'_>,
        binding: crate::server::CallerMmsRcbBinding<'_>,
        require_complete_footprint: bool,
    ) -> Result<super::super::CallerMmsReportProvenance, super::super::CallerMmsReportProvenanceError>
    {
        use crate::server::{CallerMmsReportProvenance, CallerMmsReportProvenanceError as Error};
        let model = prepared.model_version().ok_or(Error::ModelVersion)?;
        dataset
            .validate_mapped_reference(binding.data_set, self.runtime.changes.member_count())
            .map_err(Error::Dataset)?;
        if require_complete_footprint {
            prepared.validate_complete_activation_footprint(dataset, &self.staging)?;
        } else {
            prepared.validate_named_event_members(dataset, &self.staging)?;
        }
        Ok(CallerMmsReportProvenance::new(
            model,
            dataset.identity(),
            binding.configuration_revision,
        ))
    }
}

impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    pub(in crate::server) fn validate_named_event_members(
        &self,
        dataset: crate::server::CallerMmsBoundDataSet<'_>,
        staging: &CallerMmsReportEventStaging<'_, '_, '_>,
    ) -> Result<(), crate::server::CallerMmsReportProvenanceError> {
        use crate::server::CallerMmsReportProvenanceError as Error;
        let variables = dataset.list().definition.variables;
        let mut work = variables.len();
        if work > staging.projection.max_projection_work {
            return Err(Error::Work);
        }
        for (member, variable) in variables.iter().enumerate() {
            self.validate_source_projection(variable, staging.projection)
                .map_err(|error| Error::Projection { member, error })?;
        }
        let mut definitions = variables.iter().enumerate();
        let mut previous = None;
        for (member, event) in staging.bindings.iter().enumerate() {
            if previous.is_some_and(|n| n >= event.member.index) {
                return Err(Error::Member { member });
            }
            work = work
                .checked_add(event.member.source)
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Work)?;
            if work > staging.projection.max_projection_work {
                return Err(Error::Work);
            }
            let source = self
                .variable(event.member.source)
                .ok_or(Error::Member { member })?;
            let definition = loop {
                work = work.checked_add(1).ok_or(Error::Work)?;
                if work > staging.projection.max_projection_work {
                    return Err(Error::Work);
                }
                let (index, definition) = definitions.next().ok_or(Error::Member { member })?;
                if index == event.member.index {
                    break definition;
                }
            };
            if source.name != definition.name
                || event.member.selection != definition.alternate_access
            {
                return Err(Error::Member { member });
            }
            previous = Some(event.member.index);
        }
        Ok(())
    }
}

impl CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_> {
    pub(in crate::server) fn prepare(
        &mut self,
        now: u64,
        prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        let runtime = &mut *self.runtime;
        let staging = &mut self.staging;
        runtime
            .clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        if staging.bindings.iter().any(|b| {
            b.member.index >= runtime.changes.member_count()
                || b.member.reference != runtime.changes.member_reference(b.member.index)
        }) {
            return Err(CallerMmsReportRuntimeError::Report(
                CallerMmsReportSampleError::Plan("original data-set binding"),
            ));
        }
        let enabled = if runtime.clock.is_sampling() {
            runtime.clock.config.triggers
        } else {
            crate::caller_ied::rcb::TriggerOptions::default()
        };
        let selected = prepared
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
        if staging.values.len() < selected {
            return Err(CallerMmsReportRuntimeError::Report(
                CallerMmsReportSampleError::Changes(CallerMmsCandidateReportError::Workspace {
                    required: selected,
                }),
            ));
        }
        for (member, (mapping, value)) in staging.members[..selected]
            .iter()
            .zip(staging.values.iter_mut())
            .enumerate()
        {
            value
                .stage(|bytes| {
                    prepared.encode_candidate_projection_into(
                        mapping.source,
                        mapping.selection,
                        staging.projection,
                        bytes,
                    )
                })
                .map_err(|error| {
                    CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Changes(
                        CallerMmsCandidateReportError::Projection { member, error },
                    ))
                })?;
        }
        let source = ProjectedChanges {
            members: &staging.members[..selected],
            values: staging.values,
        };
        runtime
            .changes
            .prepare_source_provenanced(&source, now, self.provenance)
            .map_err(|e| {
                CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(e))
            })?;
        self.selected = selected;
        Ok(selected)
    }
    pub(in crate::server) fn commit(&mut self, now: u64) {
        let source = ProjectedChanges {
            members: &self.staging.members[..self.selected],
            values: self.staging.values,
        };
        self.runtime
            .changes
            .prepare_source_provenanced(&source, now, self.provenance)
            .expect("exclusively preflighted complete stream admission")
            .commit();
        self.runtime.clock.last_now = Some(now);
    }
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    /// Validate exact retained dataset/Write parent/selection mappings, then atomically stage one
    /// original RCB window with copied model/definition/revision provenance. The original model
    /// must be versioned. A differently tagged or legacy pending window cannot be relabelled or
    /// merged. No checked capability or registry/request pointer survives the synchronous call.
    /// # Errors
    /// Unversioned model, mapping/reference/work bound, original event/window/history refusal.
    /// Model, windows, proof, counters and journal remain unchanged on refusal; scratch may change.
    pub fn stage_named_report_events(
        self,
        now: u64,
        target: &mut CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>,
        dataset: crate::server::CallerMmsBoundDataSet<'_>,
        binding: crate::server::CallerMmsRcbBinding<'_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_named_report_events_group(
            now,
            core::slice::from_mut(target),
            &[(dataset, binding)],
            journal,
        )
    }
    /// Atomically stage several version-qualified original windows from one prepared Write.
    /// Sources correspond exactly to target order. Every complete retained definition, original
    /// Write mapping and pending-window lineage is checked before any model/journal/window commit.
    /// Different targets may use different definitions, revisions and sparse Write mappings.
    /// Disabled targets validate their sources but retain no event values or proof.
    /// # Errors
    /// Target/source cardinality, provenance, event/window/clock or journal refusal. All retained
    /// owners remain unchanged on refusal; temporary projection workspace may change.
    pub fn stage_named_report_events_group(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: &[(
            crate::server::CallerMmsBoundDataSet<'_>,
            crate::server::CallerMmsRcbBinding<'_>,
        )],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_named_report_events_resolved(
            now,
            targets,
            sources.iter().copied().map(Ok),
            journal,
        )
    }
    pub(in crate::server) fn stage_named_report_events_resolved<'dataset, 'binding>(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                (
                    crate::server::CallerMmsBoundDataSet<'dataset>,
                    crate::server::CallerMmsRcbBinding<'binding>,
                ),
                crate::server::CallerMmsReportProvenanceError,
            >,
        >,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        // Proofs belong only to this synchronous transaction. Clear the admitted prefix even
        // when a later source, projection, clock, window or journal refuses.
        let result = (|| {
            prepare_named_sources(&self, targets, sources)?;
            self.stage_report_events(now, targets, journal)
        })();
        for target in targets {
            target.provenance = None;
        }
        result
    }
    /// Stage current named-source report windows and one original LCB/journal in the same
    /// existing model transaction. Complete source mappings precede any publication; transient
    /// proof stamps are cleared on every success/refusal. No heap, callback or I/O.
    /// # Errors
    /// Source cardinality/identity/work/projection or original report/log/history admission.
    /// # Panics
    /// Only if exclusive original transaction invariants contradict completed preflight.
    pub fn stage_named_report_events_lcb(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: &[(
            crate::server::CallerMmsBoundDataSet<'_>,
            crate::server::CallerMmsRcbBinding<'_>,
        )],
        log: crate::server::CallerMmsLogEventTarget<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_named_report_events_lcbs(now, targets, sources, &mut [log], &mut [None])
    }
    /// Combine qualified RCB windows with multiple original LCB/journal destinations through
    /// their existing complete preflight and single model commit. Scratch follows the original
    /// multi-LCB contract; all report proof stamps are released even on a late log refusal.
    /// # Errors
    /// Source resolution or original report/log/clock/workspace/history admission.
    /// # Panics
    /// Only if exclusive original transaction invariants contradict completed preflight.
    pub fn stage_named_report_events_lcbs<'work, 'name, 'slots, 'memory>(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: &[(
            crate::server::CallerMmsBoundDataSet<'_>,
            crate::server::CallerMmsRcbBinding<'_>,
        )],
        logs: &'work mut [crate::server::CallerMmsLogEventTarget<
            '_,
            'name,
            'slots,
            'memory,
            '_,
            '_,
            '_,
        >],
        scratch: &mut [Option<
            crate::server::CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>,
        >],
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_named_report_events_lcbs_resolved(
            now,
            targets,
            sources.iter().copied().map(Ok),
            logs,
            scratch,
        )
    }
    pub(in crate::server) fn stage_named_report_events_lcbs_resolved<
        'work,
        'name,
        'slots,
        'memory,
        'dataset,
        'binding,
    >(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                (
                    crate::server::CallerMmsBoundDataSet<'dataset>,
                    crate::server::CallerMmsRcbBinding<'binding>,
                ),
                crate::server::CallerMmsReportProvenanceError,
            >,
        >,
        logs: &'work mut [crate::server::CallerMmsLogEventTarget<
            '_,
            'name,
            'slots,
            'memory,
            '_,
            '_,
            '_,
        >],
        scratch: &mut [Option<
            crate::server::CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>,
        >],
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        let result = (|| {
            prepare_named_sources(&self, targets, sources)?;
            self.stage_report_events_lcbs(now, targets, logs, scratch)
        })();
        for target in targets {
            target.provenance = None;
        }
        result
    }
    /// Detect/project every stream and preflight all fixed BufTm windows before one optional
    /// journal/model commit. A late stream/history refusal preserves every retained window,
    /// model, history, clock and counter; only temporary workspace may change. Disabled streams
    /// validate bindings/time without accumulating. Empty targets commit only model/history.
    /// Every stream sees the same original/final candidates. No callbacks, allocation or I/O.
    /// Returns aggregate selected stream-member events, counting positions in each stream.
    /// Delivery/outbox lifecycle remains per original destination.
    /// # Errors
    /// Original stream binding/projection/time/window or optional journal admission refusal.
    /// # Panics
    /// Only if private exclusive preflight/commit invariants are violated.
    pub fn stage_report_events(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_report_events_admitted(now, targets, journal, || Ok(()))
    }
    pub(in crate::server) fn stage_report_events_admitted<E: From<CallerMmsReportRuntimeError>>(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
        admit: impl FnOnce() -> Result<(), E>,
    ) -> Result<usize, E> {
        let mut selected = 0usize;
        for target in targets.iter_mut() {
            selected = selected.checked_add(target.prepare(now, &self)?).ok_or(
                CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Plan(
                    "aggregate event count overflow",
                )),
            )?;
        }
        let pending = journal
            .map(|(journal, record)| self.prepare_log(journal, record))
            .transpose()
            .map_err(|e| {
                CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Changes(
                    CallerMmsCandidateReportError::Publication(e),
                ))
            })?;
        admit()?;
        if let Some(pending) = pending {
            pending.commit();
        }
        self.commit();
        for target in targets {
            target.commit(now);
        }
        Ok(selected)
    }
}

fn prepare_named_sources<'dataset, 'binding>(
    prepared: &CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
    sources: impl ExactSizeIterator<
        Item = Result<
            (
                crate::server::CallerMmsBoundDataSet<'dataset>,
                crate::server::CallerMmsRcbBinding<'binding>,
            ),
            crate::server::CallerMmsReportProvenanceError,
        >,
    >,
) -> Result<(), CallerMmsReportRuntimeError> {
    use crate::server::CallerMmsReportProvenanceError as Error;
    if sources.len() != targets.len() {
        return Err(CallerMmsReportRuntimeError::Provenance(Error::Targets {
            targets: targets.len(),
            sources: sources.len(),
        }));
    }
    for (target, source) in targets.iter_mut().zip(sources) {
        let (dataset, binding) = source.map_err(CallerMmsReportRuntimeError::Provenance)?;
        target.provenance = Some(
            target
                .validate_named_source(prepared, dataset, binding)
                .map_err(CallerMmsReportRuntimeError::Provenance)?,
        );
    }
    Ok(())
}
