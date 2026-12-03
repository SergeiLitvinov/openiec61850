//! Joint original registry/LCB/RCB engineering with retained outbox admission.
use super::{
    CallerMmsLcbReconfiguration, CallerMmsLcbReconfigurationError, CallerMmsLcbReconfigurationSlot,
    CallerMmsRcbBinding, CallerMmsReportAssociation, CallerMmsReportChangeBuffer,
    CallerMmsReportCommand, CallerMmsReportRuntime, CallerMmsReportRuntimeError,
    CallerNamedListBindingError, CallerNamedListIdentity, CallerNamedListPreparedBatch,
    report_sampling::RebindingCandidate,
};
use crate::{
    caller_ied::{
        rcb::{CallerRcbAttribute, CallerRcbValue, UrcbAttribute},
        report::CallerReportOutbox,
    },
    data::BorrowedData,
};

/// Original RCB owners plus explicit final engineering and optional replacement storage.
pub struct CallerMmsRcbReconfiguration<
    'owner,
    'request,
    'binding,
    'slots,
    'name,
    'memory,
    'queue,
    'bytes,
> {
    /// Original disabled runtime, reserved by association; pending changes must already be empty.
    pub runtime: &'owner mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    /// Original live endpoint metadata, atomically replaced on success.
    pub binding: &'owner mut CallerMmsRcbBinding<'binding>,
    /// Original captured dataset version, replaced on success.
    pub identity: &'owner mut CallerNamedListIdentity,
    /// Proposed metadata; endpoint reference/class must stay unchanged. ConfRev is explicit.
    pub proposed: CallerMmsRcbBinding<'binding>,
    /// Complete proposed references in original fixed member order. Strings outlive runtime use.
    pub references: &'request [Option<&'name str>],
    /// Optional caller-owned slot holding a fresh attached empty buffer. Success swaps it with
    /// the original buffer; failure preserves the slot and both buffers. Supports member-count
    /// and per-member byte capacity changes. BufTm follows original runtime/config commands.
    pub replacement:
        Option<&'owner mut Option<CallerMmsReportChangeBuffer<'slots, 'name, 'memory>>>,
    /// Original empty outbox, immutably held through admission and commit. A shared queue must
    /// be entirely empty; lower-admitted/in-flight work still requires external quiescence.
    pub outbox: &'request CallerReportOutbox<'queue, 'bytes>,
    /// Original association id and generation; ownership is checked by the runtime.
    pub association: CallerMmsReportAssociation,
    /// Definition operation index, or None to retain the original identity.
    pub definition_update: Option<usize>,
    /// Optional original commands after metadata admission, bounded by the common maximum.
    pub commands: &'request [CallerMmsReportCommand],
}
/// Caller-owned temporary candidates with no borrowed runtime/queue/metadata views.
#[derive(Default)]
pub struct CallerMmsRcbReconfigurationSlot {
    pending: Option<(RebindingCandidate, CallerNamedListIdentity)>,
}
pub(in crate::server) struct ProducerCandidates<'a> {
    pub(in crate::server) logs: &'a mut [CallerMmsLcbReconfigurationSlot],
    pub(in crate::server) reports: &'a mut [CallerMmsRcbReconfigurationSlot],
}
impl Drop for ProducerCandidates<'_> {
    fn drop(&mut self) {
        for slot in self.logs.iter_mut() {
            slot.clear();
        }
        for slot in self.reports.iter_mut() {
            slot.pending = None;
        }
    }
}
/// Explicit fixed candidate arrays and identity output for one complete transaction.
pub struct CallerMmsProducerReconfigurationWorkspace<'a> {
    /// One candidate per original LCB.
    pub logs: &'a mut [CallerMmsLcbReconfigurationSlot],
    /// One candidate per original report runtime; cleared on return.
    pub reports: &'a mut [CallerMmsRcbReconfigurationSlot],
    /// One final Option identity per definition operation, with preserved unused tail.
    pub identities: &'a mut [Option<CallerNamedListIdentity>],
}
/// Local joint engineering refusal; not an inferred normative MMS error mapping.
#[derive(Debug)]
pub enum CallerMmsProducerReconfigurationError {
    /// A drained transaction needs leases for the actual affected connected transports.
    Transports,
    /// Original definition/LCB coordinator refused.
    Logs(CallerMmsLcbReconfigurationError),
    /// Positive maximum/count/candidate storage cannot cover the complete report batch.
    Workspace,
    /// Original outbox still retains reports; no bytes are silently discarded.
    Queued {
        /// Report target index.
        index: usize,
    },
    /// Invalid/changed endpoint, text, class, duplicate endpoint, member count or references.
    Engineering {
        /// Report target index.
        index: usize,
    },
    /// Original/final exact dataset identity/reference/member mismatch.
    Binding {
        /// Report target index.
        index: usize,
        /// Original typed refusal.
        error: CallerNamedListBindingError,
    },
    /// Original owner, pending changes, time or command admission refused.
    Runtime {
        /// Report target index.
        index: usize,
        /// Original typed refusal.
        error: CallerMmsReportRuntimeError,
    },
}
impl core::fmt::Display for CallerMmsProducerReconfigurationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "producer reconfiguration: {self:?}")
    }
}
impl core::error::Error for CallerMmsProducerReconfigurationError {}

fn key<'a>(
    binding: CallerMmsRcbBinding<'a>,
    bytes: &'a mut [u8; 64],
) -> Result<crate::variable_access::ObjectName<'a>, ()> {
    let attr = match binding.reference.class() {
        crate::caller_ied::report::ReportClass::Unbuffered => {
            CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId)
        }
        crate::caller_ied::report::ReportClass::Buffered => CallerRcbAttribute::Buffered(
            crate::caller_ied::rcb::BrcbAttribute::Common(UrcbAttribute::ReportId),
        ),
    };
    binding
        .reference
        .attribute_into(attr, 64, bytes)
        .map_err(|_| ())
}
fn valid(binding: CallerMmsRcbBinding<'_>) -> bool {
    [
        (UrcbAttribute::ReportId, binding.report_id),
        (UrcbAttribute::DataSet, binding.data_set),
    ]
    .into_iter()
    .all(|(attr, text)| {
        CallerRcbValue::read(
            CallerRcbAttribute::Unbuffered(attr),
            BorrowedData::VisibleString(text.as_bytes()),
        )
        .is_ok()
    })
}
fn final_members(
    target: &CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>,
    now: u64,
    index: usize,
) -> Result<usize, CallerMmsProducerReconfigurationError> {
    use CallerMmsProducerReconfigurationError as Error;
    match &target.replacement {
        Some(slot) => {
            let buffer = slot.as_ref().ok_or(Error::Engineering { index })?;
            target
                .runtime
                .validate_replacement(buffer, now)
                .map_err(|error| Error::Runtime { index, error })?;
            Ok(buffer.member_count())
        }
        None => Ok(target.runtime.changes().member_count()),
    }
}
impl CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    /// Commit the original producer transaction while actual locally drained MMS runners remain
    /// immutably leased. Includes every affected transport; lower driver/kernel/device draining
    /// and correct runner-to-producer mapping remain application engineering responsibilities.
    /// Leases block pumping/queueing for the complete synchronous call. No I/O or allocation.
    /// # Errors
    /// Empty source lease array or any original producer/definition/history admission refusal.
    pub fn commit_with_drained_producers(
        self,
        now: u64,
        logs: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
        reports: &mut [CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
        maximum: usize,
        workspace: CallerMmsProducerReconfigurationWorkspace<'_>,
        transports: &[crate::runner::CallerMmsEngineeringLease<'_, '_, '_>],
    ) -> Result<usize, CallerMmsProducerReconfigurationError> {
        if transports.is_empty() {
            return Err(CallerMmsProducerReconfigurationError::Transports);
        }
        self.commit_with_producers(now, logs, reports, maximum, workspace)
    }
    /// Admit final definitions, original disabled LCBs and original disabled report runtimes as
    /// one transaction. Checks old/final dataset versions, endpoint identity, complete fixed
    /// member/reference profiles, original empty outboxes, reservations, BufTm and all commands
    /// before any live mutation. Explicit proposed ConfRev/RptID/DatSet/options are published
    /// together; counters/storage survive. No allocation, callback, driver or queue discard.
    /// All affected consumers must be included and externally quiescent, including lower queues.
    /// Scratch metadata is cleared on every return; scratch spare bytes may change on refusal.
    /// # Errors
    /// Any report admission or original definition/LCB admission refusal preserves every live
    /// producer/definition/metadata/queue and identity output. Positive maximum bounds each
    /// producer array and each command batch. Without replacement, member count stays fixed.
    /// # Panics
    /// Only if private candidate metadata contradicts successful exclusive preflight.
    pub fn commit_with_producers(
        self,
        now: u64,
        logs: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
        reports: &mut [CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
        maximum: usize,
        workspace: CallerMmsProducerReconfigurationWorkspace<'_>,
    ) -> Result<usize, CallerMmsProducerReconfigurationError> {
        use CallerMmsProducerReconfigurationError as Error;
        let CallerMmsProducerReconfigurationWorkspace {
            logs: log_candidates,
            reports: report_candidates,
            identities: output,
        } = workspace;
        if maximum == 0 || reports.len() > maximum || report_candidates.len() < reports.len() {
            return Err(Error::Workspace);
        }
        let result = (|| {
            prepare_reports(&self, now, reports, maximum, report_candidates)?;
            let count = self
                .commit_with_lcbs(now, logs, maximum, log_candidates, output)
                .map_err(Error::Logs)?;
            commit_reports(now, reports, report_candidates);
            Ok(count)
        })();
        for slot in &mut report_candidates[..reports.len()] {
            slot.pending = None;
        }
        result
    }
}

pub(in crate::server) fn prepare_reports(
    definitions: &CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_>,
    now: u64,
    reports: &[CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
    maximum: usize,
    report_candidates: &mut [CallerMmsRcbReconfigurationSlot],
) -> Result<(), CallerMmsProducerReconfigurationError> {
    use CallerMmsProducerReconfigurationError as Error;
    if maximum == 0 || reports.len() > maximum || report_candidates.len() < reports.len() {
        return Err(Error::Workspace);
    }
    for (index, target) in reports.iter().enumerate() {
        if !target.outbox.is_empty() {
            return Err(Error::Queued { index });
        }
        let original_count = target.runtime.changes().member_count();
        let count = final_members(target, now, index)?;
        let refs_valid = target
            .references
            .iter()
            .all(|r| r.is_some_and(|r| crate::caller_ied::report::valid_report_text(r.as_bytes())));
        let mut before = [0; 64];
        let mut after = [0; 64];
        if !valid(*target.binding)
            || !valid(target.proposed)
            || count != target.references.len()
            || target.runtime.clock().config().class != target.proposed.reference.class()
            || key(*target.binding, &mut before) != key(target.proposed, &mut after)
            || target
                .references
                .iter()
                .flatten()
                .any(|r| !crate::caller_ied::report::valid_report_text(r.as_bytes()))
        {
            return Err(Error::Engineering { index });
        }
        for previous in &reports[..index] {
            let mut other = [0; 64];
            if key(previous.proposed, &mut other) == key(target.proposed, &mut after) {
                return Err(Error::Engineering { index });
            }
        }
        definitions
            .bind_original(*target.identity, target.association.id)
            .and_then(|set| set.validate_mapped_reference(target.binding.data_set, original_count))
            .map_err(|error| Error::Binding { index, error })?;
        let id = match target.definition_update {
            Some(position) => definitions
                .identity_at(position)
                .map_err(|e| Error::Logs(e.into()))?
                .ok_or(Error::Binding {
                    index,
                    error: CallerNamedListBindingError::Stale,
                })?,
            None => *target.identity,
        };
        definitions
            .bind_final(id, target.association.id)
            .and_then(|set| {
                set.validate_mapped_reference(target.proposed.data_set, count)
                    .map_err(Into::into)
            })
            .map_err(|e| Error::Logs(e.into()))?;
        let candidate = target
            .runtime
            .simulate_rebinding(
                target.association,
                now,
                target.proposed.options,
                refs_valid,
                target.commands,
                maximum,
            )
            .map_err(|error| Error::Runtime { index, error })?;
        report_candidates[index].pending = Some((candidate, id));
    }
    Ok(())
}
pub(in crate::server) fn commit_reports(
    now: u64,
    reports: &mut [CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
    report_candidates: &mut [CallerMmsRcbReconfigurationSlot],
) {
    for (target, slot) in reports.iter_mut().zip(report_candidates.iter_mut()) {
        let (candidate, id) = slot
            .pending
            .take()
            .expect("prepared original report runtime");
        candidate.commit_rebinding(
            target.runtime,
            now,
            target.references,
            target.replacement.as_deref_mut(),
        );
        *target.binding = target.proposed;
        *target.identity = id;
    }
}
