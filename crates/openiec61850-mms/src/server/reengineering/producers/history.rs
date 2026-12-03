//! Private capture-epoch preparation inside the original model/producer transaction.
use super::{CallerMmsModelProducerError as Error, CallerMmsRcbReconfiguration};
use crate::{
    caller_ied::report::ReportClass,
    server::{
        CallerBrcbHistoryError, CallerBrcbReportRuntime, CallerMmsModelVersion,
        CallerMmsReportProvenance, CallerNamedListPreparedBatch,
    },
};
/// One original retained history mapped explicitly to an original report transaction position.
/// Construction grants no authority and does not change ingress, records or control state.
pub struct CallerMmsBrcbHistoryReconfiguration<'owner, 'slots, 'memory> {
    report: usize,
    runtime: &'owner mut CallerBrcbReportRuntime<'slots, 'memory>,
    prepared: Option<CallerMmsReportProvenance>,
}
impl<'owner, 'slots, 'memory> CallerMmsBrcbHistoryReconfiguration<'owner, 'slots, 'memory> {
    /// Lend the actual original history; the coordinator validates mapping, source and quiescence.
    pub fn new(
        report: usize,
        runtime: &'owner mut CallerBrcbReportRuntime<'slots, 'memory>,
    ) -> Self {
        Self {
            report,
            runtime,
            prepared: None,
        }
    }
}
pub(super) struct Histories<'a, 'owner, 'slots, 'memory>(
    pub(super) &'a mut [CallerMmsBrcbHistoryReconfiguration<'owner, 'slots, 'memory>],
);
impl Drop for Histories<'_, '_, '_, '_> {
    fn drop(&mut self) {
        for target in &mut *self.0 {
            target.prepared = None;
        }
    }
}
impl Histories<'_, '_, '_, '_> {
    pub(super) fn prepare(
        &mut self,
        old: CallerMmsModelVersion,
        next: CallerMmsModelVersion,
        definitions: &CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_>,
        reports: &[CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
        maximum: usize,
    ) -> Result<(), Error> {
        if self.0.len() > maximum || self.0.len() > 64 {
            return Err(Error::History {
                index: 0,
                error: CallerBrcbHistoryError::Storage,
            });
        }
        for index in 0..self.0.len() {
            let position = self.0[index].report;
            if self.0[..index].iter().any(|prior| prior.report == position) {
                return Err(Error::History {
                    index,
                    error: CallerBrcbHistoryError::Storage,
                });
            }
            let report = reports.get(position).ok_or(Error::History {
                index,
                error: CallerBrcbHistoryError::Members,
            })?;
            if report.binding.reference.class() != ReportClass::Buffered
                || report.proposed.reference.class() != ReportClass::Buffered
            {
                return Err(Error::History {
                    index,
                    error: CallerBrcbHistoryError::Members,
                });
            }
            let id = if let Some(update) = report.definition_update {
                definitions
                    .identity_at(update)
                    .map_err(Error::Definitions)?
                    .ok_or(Error::History {
                        index,
                        error: CallerBrcbHistoryError::Provenance,
                    })?
            } else {
                *report.identity
            };
            let final_set = definitions
                .bind_final(id, report.association.id)
                .map_err(Error::Definitions)?;
            if final_set.list().owner.is_some() {
                return Err(Error::History {
                    index,
                    error: CallerBrcbHistoryError::Owner,
                });
            }
            let original = CallerMmsReportProvenance::new(
                old,
                *report.identity,
                report.binding.configuration_revision,
            );
            self.0[index]
                .runtime
                .prepare_epoch(
                    original,
                    *report.binding,
                    report.runtime.changes().member_count(),
                    report.references.len(),
                )
                .map_err(|error| Error::History { index, error })?;
            self.0[index].prepared = Some(CallerMmsReportProvenance::new(
                next,
                id,
                report.proposed.configuration_revision,
            ));
        }
        Ok(())
    }
    pub(super) fn commit(&mut self) {
        for target in &mut *self.0 {
            target.runtime.commit_epoch(
                target
                    .prepared
                    .take()
                    .expect("prepared original history epoch"),
            );
        }
    }
}
