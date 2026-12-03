//! Exclusive prepared model writes and atomic journal/report-outbox publication.
use super::{CallerMmsModel, CallerMmsModelError, CallerMmsWriteBuffer, CallerMmsWriteLimits};
use crate::{
    caller_ied::report::{
        CallerReportOutbox, CallerReportOutboxBatch, CallerReportOutboxEntry,
        CallerReportOutboxError,
    },
    data::{BorrowedData, BorrowedDataValues, decode_data_borrowed_with_limits},
    journal::CallerJournalStore,
    server::{CallerMmsAccessPolicy, CallerMmsJournalRecord, CallerMmsLoggedWriteError},
    variable_access::{BorrowedVariableSpecification, BorrowedVariables},
};
mod events;
mod reports;
pub use events::{
    CallerMmsEventBinding, CallerMmsEventError, CallerMmsEventTrigger, CallerMmsEventWorkspace,
};
pub use reports::{
    CallerMmsCandidatePublication, CallerMmsCandidateReportError, CallerMmsCandidateReportPlan,
    CallerMmsReportMemberMapping,
};

/// Explicit local report staging accompanying one prepared model/journal publication.
/// Packets are supplied by the trusted application, using `candidate`/`candidate_encoded` to
/// derive their values when appropriate. No RCB data-set mapping, triggers, counters, automatic
/// segmentation or destination authorization is inferred. All workspace is temporary.
pub struct CallerMmsReportPublication<'work, 'slots, 'memory, 'entry> {
    /// Original destination's exclusively borrowed fixed report queue.
    pub outbox: &'work mut CallerReportOutbox<'slots, 'memory>,
    /// Complete producer/encoded segments, in FIFO order. Empty means no report trigger.
    pub entries: &'work [CallerReportOutboxEntry<'entry>],
    /// Inclusion bitmap fitting the largest produced data set; may change on refusal.
    pub inclusion: &'work mut [u8],
    /// One measured-length workspace element per report entry; may change on refusal.
    pub lengths: &'work mut [usize],
    /// Injected application monotonic time for this complete batch admission.
    pub now: u64,
}
/// Failure before model, journal metadata and report batch publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsPublicationError {
    /// Label or journal grammar/identity/time/storage refusal.
    Journal(CallerMmsLoggedWriteError),
    /// Complete report batch grammar/time/identity/storage refusal.
    Reports(CallerReportOutboxError),
}
impl core::fmt::Display for CallerMmsPublicationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Journal(e) => e.fmt(f),
            Self::Reports(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsPublicationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Journal(e) => Some(e),
            Self::Reports(e) => Some(e),
        }
    }
}
/// A completely staged local transaction, exclusively borrowing its original model.
/// Peer Write construction requires authorization; trusted process construction is application-only.
/// Drop to abort without changing retained values, or consume through `commit`/publication.
/// Candidate views borrow immutable scratch independently of this object's own lifetime, so
/// report descriptors can refer to them while the prepared operation is consumed. No policy
/// callback runs after construction, and neither mutable model nor scratch access escapes.
#[must_use = "commit/publish the prepared write, or drop it to preserve the original model"]
pub struct CallerMmsPreparedWrite<
    'model,
    'rows,
    'name,
    'schema,
    'values,
    'request,
    'scratch,
    'memory,
> {
    model: &'model mut CallerMmsModel<'rows, 'name, 'schema, 'values>,
    variables: BorrowedVariables<'request>,
    scratch: &'scratch [CallerMmsWriteBuffer<'memory>],
}
impl<'rows, 'name, 'schema, 'values> CallerMmsModel<'rows, 'name, 'schema, 'values> {
    /// Stage trusted physical/process assignments in the original caller-owned model.
    /// Unlike peer Write, this application-only entry point accepts read-only input attributes
    /// without running peer authorization callbacks or changing their registered permissions.
    /// It uses the same complete selected candidate, schema, capacity, overlap and work checks.
    /// Repeated parents/branches still require explicit disjoint-selection opt-in.
    /// The returned exclusive transaction supports existing RCB/LCB/history/outbox publication;
    /// dropping it preserves the original model. Staging alone publishes no events or I/O.
    /// Bind actual source footprints, quality/time, destination and association generations
    /// explicitly. This method neither authorizes a control command nor implements CO semantics.
    /// # Errors
    /// Invalid request, value count, quota, unknown target, selection, schema or scratch capacity.
    /// Failure preserves model metadata/values; caller scratch may change.
    pub fn prepare_process_update<'model, 'request, 'scratch, 'memory>(
        &'model mut self,
        variables: BorrowedVariables<'request>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &'scratch mut [CallerMmsWriteBuffer<'memory>],
    ) -> Result<
        CallerMmsPreparedWrite<'model, 'rows, 'name, 'schema, 'values, 'request, 'scratch, 'memory>,
        CallerMmsModelError,
    > {
        self.stage_assignments(
            variables,
            values,
            limits,
            scratch,
            super::AssignmentSource::Process,
        )?;
        Ok(CallerMmsPreparedWrite {
            model: self,
            variables,
            scratch,
        })
    }

    /// Stage and authorize every selected candidate without changing retained model bytes.
    /// Complete request/schema/capacity/overlap checks precede batch/member policy callbacks.
    /// The returned exclusive object retains the original request selection and immutable
    /// candidate scratch; it permits no model edits between admission and deterministic commit.
    /// Dropping it releases all borrows without a mutation; scratch/policy effects can change.
    /// Server handlers must preflight complete success/negative replies first.
    /// # Errors
    /// The same selected staging and aggregate/member denials as atomic authorized Write.
    pub fn prepare_selected_authorized_write<'model, 'request, 'scratch, 'memory>(
        &'model mut self,
        variables: BorrowedVariables<'request>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &'scratch mut [CallerMmsWriteBuffer<'memory>],
        policy: &mut impl CallerMmsAccessPolicy,
    ) -> Result<
        CallerMmsPreparedWrite<'model, 'rows, 'name, 'schema, 'values, 'request, 'scratch, 'memory>,
        CallerMmsModelError,
    > {
        self.prepare_selected(variables, values, limits, scratch)?;
        self.authorize_staged(variables, values, scratch, policy)?;
        Ok(CallerMmsPreparedWrite {
            model: self,
            variables,
            scratch,
        })
    }
}
impl<'rows, 'name, 'schema, 'values, 'request, 'scratch, 'memory>
    CallerMmsPreparedWrite<'_, 'rows, 'name, 'schema, 'values, 'request, 'scratch, 'memory>
{
    pub(in crate::server) const fn original_model(
        &self,
    ) -> &CallerMmsModel<'rows, 'name, 'schema, 'values> {
        self.model
    }

    pub(in crate::server) fn model_version(&self) -> Option<crate::server::CallerMmsModelVersion> {
        self.model.version()
    }
    pub(in crate::server) const fn original_variables(&self) -> BorrowedVariables<'request> {
        self.variables
    }
    pub(in crate::server) fn validate_source_projection(
        &self,
        variable: crate::variable_access::BorrowedVariableSpecification<'_>,
        limits: crate::server::CallerMmsReadLimits,
    ) -> Result<(), CallerMmsModelError> {
        self.model
            .measure_read_response(0, BorrowedVariables::from_slice(&[variable]), limits)
            .map(|_| ())
    }
    /// Original member count; repeated-parent opt-in retains original positions.
    pub fn len(&self) -> usize {
        self.variables.len()
    }
    /// Whether the original Write has no members.
    pub fn is_empty(&self) -> bool {
        self.variables.is_empty()
    }
    /// Exact original selected member, retaining scope and AlternateAccess.
    pub fn variable(&self, index: usize) -> Option<BorrowedVariableSpecification<'request>> {
        self.variables.iter().nth(index)
    }
    /// Complete final parent Data TLV for one original member, not just its selected leaf.
    /// Repeated-parent members expose their same final combined candidate.
    pub fn candidate_encoded(&self, index: usize) -> Option<&'scratch [u8]> {
        if index >= self.len() {
            return None;
        }
        let scratch: &'scratch [CallerMmsWriteBuffer<'memory>] = self.scratch;
        scratch.get(index)?.prepared()
    }
    /// Complete final parent value using the retained model's already checked Data profile.
    /// It can be used directly in shared producer members without cloning nested data.
    /// # Panics
    /// Only if private immutable staging/model invariants are violated.
    pub fn candidate(&self, index: usize) -> Option<BorrowedData<'scratch>> {
        let variable = self.variable(index)?;
        let bytes = self.candidate_encoded(index)?;
        let limits = self
            .model
            .get(variable.name)
            .expect("prepared original target")
            .data_limits();
        Some(
            decode_data_borrowed_with_limits(bytes, limits)
                .expect("validated immutable model candidate"),
        )
    }
    /// Encode an explicit data-set projection from a complete final staged parent.
    /// Uses the normal Read projection engine, including range continuations and explicit branch
    /// opt-in. Output is detached from the model/request/scratch; errors preserve all output.
    /// The original model's name/selection depth profile and explicit Data/work quotas apply.
    /// # Errors
    /// Invalid source member/selection/schema, branch profile, output quota or short capacity.
    /// # Panics
    /// Only if private immutable prepared-target invariants are violated.
    pub fn encode_candidate_projection_into(
        &self,
        index: usize,
        selection: Option<crate::variable_access::BorrowedAlternateAccess<'_>>,
        limits: crate::server::CallerMmsReadLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        self.encode_prepared_projection_into(index, selection, limits, output, true)
    }
    /// Project the retained original parent through the same schema/Read engine as its candidate.
    /// The exclusive prepared Write prevents intervening model edits. Errors preserve output.
    /// # Errors
    /// Invalid source/selection/schema, branch profile, output quota or short capacity.
    /// # Panics
    /// Only if private immutable prepared-target invariants are violated.
    pub fn encode_original_projection_into(
        &self,
        index: usize,
        selection: Option<crate::variable_access::BorrowedAlternateAccess<'_>>,
        limits: crate::server::CallerMmsReadLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        self.encode_prepared_projection_into(index, selection, limits, output, false)
    }
    fn encode_prepared_projection_into(
        &self,
        index: usize,
        selection: Option<crate::variable_access::BorrowedAlternateAccess<'_>>,
        limits: crate::server::CallerMmsReadLimits,
        output: &mut [u8],
        candidate: bool,
    ) -> Result<usize, CallerMmsModelError> {
        let variable = self
            .variable(index)
            .ok_or(CallerMmsModelError::UnknownObject(index))?;
        let member = [BorrowedVariableSpecification {
            name: variable.name,
            alternate_access: selection,
        }];
        self.model.validate_specifications(
            BorrowedVariables::from_slice(&member),
            self.model.limits.max_read_items,
        )?;
        let original = self
            .model
            .get(variable.name)
            .expect("prepared original target");
        let value = if candidate {
            self.candidate(index).expect("prepared original candidate")
        } else {
            original.value().expect("validated retained original")
        };
        let schema = original.schema();
        super::super::projected::encode_projection_into(
            value, schema, selection, index, limits, output,
        )
    }
    /// Deterministically publish the entire prepared model batch, without validation/callback/I/O.
    /// # Panics
    /// Only if private immutable staging/model invariants are violated.
    pub fn commit(self) {
        self.model.commit_selected(self.variables, self.scratch);
    }
    /// Admit a final-parent journal snapshot, then publish history/model without reports.
    /// All errors preserve retained history/model; spare journal bytes may change.
    /// No callback, allocator or I/O runs between admission and deterministic commit.
    /// # Errors
    /// Invalid original-member labels or journal identity/time/Data/storage refusal.
    /// # Panics
    /// Only if private immutable prepared-target invariants are violated.
    pub fn commit_logged(
        self,
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
    ) -> Result<(), CallerMmsPublicationError> {
        self.prepare_log(journal, record)?.commit();
        self.commit();
        Ok(())
    }
    fn log_values<'v>(
        &'v self,
        record: CallerMmsJournalRecord<'v>,
        reasons: Option<&'v [CallerMmsReportMemberMapping<'_>]>,
    ) -> impl Iterator<Item = (&'v [u8], &'v [u8], Option<u8>)> + Clone {
        record
            .tags
            .iter()
            .zip(self.scratch.iter())
            .enumerate()
            .filter_map(move |(index, (tag, value))| {
                let reason = match reasons {
                    None => None,
                    Some(members) => {
                        let bits = members
                            .iter()
                            .filter(|m| m.source == index)
                            .filter_map(|m| m.reason)
                            .fold(0, |a, b| a | b);
                        if bits == 0 {
                            return None;
                        }
                        Some(bits)
                    }
                };
                Some((*tag, value.prepared().expect("prepared parent"), reason))
            })
    }
    pub(in crate::server) fn prepare_log<'store, 'name2, 'slots2, 'memory2>(
        &self,
        journal: &'store mut CallerJournalStore<'name2, 'slots2, 'memory2>,
        record: CallerMmsJournalRecord<'_>,
    ) -> Result<
        crate::journal::CallerJournalPreparedAppend<'store, 'name2, 'slots2, 'memory2>,
        CallerMmsPublicationError,
    > {
        self.prepare_log_with_reasons(journal, record, None)
    }
    pub(in crate::server) fn prepare_log_with_reasons<'store, 'name2, 'slots2, 'memory2>(
        &self,
        journal: &'store mut CallerJournalStore<'name2, 'slots2, 'memory2>,
        record: CallerMmsJournalRecord<'_>,
        reasons: Option<&[CallerMmsReportMemberMapping<'_>]>,
    ) -> Result<
        crate::journal::CallerJournalPreparedAppend<'store, 'name2, 'slots2, 'memory2>,
        CallerMmsPublicationError,
    > {
        CallerMmsModel::validate_record(self.variables, record)
            .map_err(CallerMmsPublicationError::Journal)?;
        let pairs = self.log_values(record, reasons);
        journal
            .prepare_values_with_reasons(record.entry_id, record.time, &pairs, record.time_key)
            .map_err(|e| CallerMmsPublicationError::Journal(CallerMmsLoggedWriteError::Journal(e)))
    }
    pub(in crate::server) fn stage_log(
        &self,
        journal: &mut crate::journal::CallerJournalPreparedBatch<'_, '_, '_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
        reasons: Option<&[CallerMmsReportMemberMapping<'_>]>,
    ) -> Result<(), CallerMmsPublicationError> {
        CallerMmsModel::validate_record(self.variables, record)
            .map_err(CallerMmsPublicationError::Journal)?;
        let pairs = self.log_values(record, reasons);
        journal
            .stage_values_with_reasons(record.entry_id, record.time, &pairs, record.time_key)
            .map_err(|e| CallerMmsPublicationError::Journal(CallerMmsLoggedWriteError::Journal(e)))
    }
    /// Publish model, one journal snapshot and a complete report batch as one local operation.
    /// Journal metadata/quotas/encoding are fully staged first, then the shared outbox validates
    /// and freezes every packet. Only successful whole-batch admission is followed by infallible
    /// journal/model commits. No application/policy callback runs between these participants.
    ///
    /// Every Result failure preserves retained model/history/report bytes, counts and report
    /// serials. Spare journal/report workspace and validated outbox clock observations may change.
    /// Empty entries mean no report trigger: journal/model still commit and the outbox/clock is
    /// untouched. Success is local publication, not wire delivery, RCB history ACK, LogControl
    /// trigger detection or a cross-thread/hardware transaction. Application packet metadata and
    /// candidate/data-set mapping remain explicit; use the candidate views to build report values.
    /// # Errors
    /// Record label/ID/time/Data/storage failure or complete outbox batch refusal.
    /// # Panics
    /// Only if private immutable staging/model invariants are violated.
    pub fn publish_logged_reports(
        self,
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
        reports: CallerMmsReportPublication<'_, '_, '_, '_>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsPublicationError> {
        CallerMmsModel::validate_record(self.variables, record)
            .map_err(CallerMmsPublicationError::Journal)?;
        let pairs = record
            .tags
            .iter()
            .zip(self.scratch.iter())
            .map(|(tag, buffer)| {
                (
                    *tag,
                    buffer
                        .prepared()
                        .expect("fully staged complete model candidate"),
                )
            });
        let pending_journal = journal
            .prepare_values(record.entry_id, record.time, &pairs, record.time_key)
            .map_err(|e| {
                CallerMmsPublicationError::Journal(CallerMmsLoggedWriteError::Journal(e))
            })?;
        let CallerMmsReportPublication {
            outbox,
            entries,
            inclusion,
            lengths,
            now,
        } = reports;
        let receipt = if entries.is_empty() {
            None
        } else {
            Some(
                outbox
                    .enqueue_batch(entries, inclusion, lengths, now)
                    .map_err(CallerMmsPublicationError::Reports)?,
            )
        };
        pending_journal.commit();
        self.commit();
        Ok(receipt)
    }
}
