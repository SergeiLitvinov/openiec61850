//! Source families share the same producer commit and cross-check all extra owners.
use super::{CommitGuard, Region};
use crate::OpenIec61850ArenaProducerReconfiguration;
use openiec61850_mms::{
    server::{
        CallerMmsModel, CallerMmsModelVersion, CallerMmsReadLimits, CallerNamedListIdentity,
        CallerNamedListRegistry,
    },
    variable_access::VariableAccessLimits,
};
impl<A: CommitGuard, B: CommitGuard> CommitGuard for (A, B) {
    unsafe fn publication_region(
        &self,
        owners: &[Region],
        extra: Region,
        request: OpenIec61850ArenaProducerReconfiguration,
    ) -> Result<(), i32> {
        unsafe {
            self.0.publication_region(owners, extra, request)?;
            self.1.publication_region(owners, extra, request)
        }
    }
    unsafe fn prepare(
        &mut self,
        owners: &[Region],
        additional: &[Region],
        model: Region,
        request: OpenIec61850ArenaProducerReconfiguration,
        counts: &[usize],
        mut validate: impl FnMut(Region) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let (a, b) = self;
        unsafe {
            a.prepare(owners, additional, model, request, counts, |extra| {
                b.publication_region(owners, extra, request)?;
                validate(extra)
            })?;
            b.prepare(owners, additional, model, request, counts, |extra| {
                a.publication_region(owners, extra, request)?;
                validate(extra)
            })
        }
    }
    fn validate_model(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        registry: &CallerNamedListRegistry<'_, '_>,
        limits: CallerMmsReadLimits,
        variables: VariableAccessLimits,
    ) -> Result<(), i32> {
        self.0.validate_model(model, registry, limits, variables)?;
        self.1.validate_model(model, registry, limits, variables)
    }
    fn committed(
        &mut self,
        logs: &[CallerNamedListIdentity],
        reports: &[CallerNamedListIdentity],
        version: Option<CallerMmsModelVersion>,
    ) {
        self.0.committed(logs, reports, version);
        self.1.committed(logs, reports, version);
    }
}
