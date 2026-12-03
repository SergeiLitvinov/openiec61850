//! Scoped original-runtime handoff; no duplicate mutable runtime or retained producer table.
use super::{
    CallerMmsRcbAccessPolicy, CallerMmsRcbGroupService, CallerMmsRcbService,
    CallerMmsRcbServiceContext, Error,
};
use crate::server::{
    CallerMmsBoundDataSet, CallerMmsReportEventStaging, CallerMmsReportEventTarget,
    CallerMmsReportProvenanceError, CallerMmsReportRuntimeError, CallerNamedListIdentity,
    CallerNamedListRegistry,
};

impl<'slots, 'name, 'memory, P: CallerMmsRcbAccessPolicy + ?Sized>
    CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, 'slots, 'name, 'memory, '_, '_, P>>
{
    /// Temporarily lend the same original RCBs used by MMS to one local publication.
    /// One staging descriptor is required per endpoint, in endpoint order; none is skipped.
    /// The iterator is exact-sized and allocation-free. End the iterator and all yielded
    /// targets before accessing this group again. Construction changes no model, clocks,
    /// owners, windows or history.
    /// Attached BRCB histories/principals and service policies remain on the original services.
    /// Their capture/drain is separate from admission into each original pending window.
    ///
    /// The supplied context must match every service's trusted association/generation/time.
    /// This local borrow grants no peer authority. Event mappings/projections, clock/capacity
    /// and physical admission remain the original publication transaction's responsibility.
    /// Materialize targets only in explicit caller storage and end their lifetime before
    /// routing another MMS member. An empty group requires empty staging and yields no targets.
    /// # Errors
    /// Incomplete/excess staging, inconsistent/duplicate endpoint table or a foreign context.
    /// No target is lent before the complete table passes validation.
    /// ```compile_fail
    /// use openiec61850_mms::server::*;
    /// fn overlapping<P: CallerMmsRcbAccessPolicy>(
    ///     group: &mut CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P>>,
    ///     staging: &mut [CallerMmsReportEventStaging<'_, '_, '_>],
    ///     context: CallerMmsRcbServiceContext,
    /// ) {
    ///     let targets = group.event_targets(context, staging).unwrap();
    ///     group.set_context(context); // Original RCBs are still lent to publication.
    ///     drop(targets);
    /// }
    /// ```
    pub fn event_targets<'a, 'binding, 'value>(
        &'a mut self,
        context: CallerMmsRcbServiceContext,
        staging: &'a mut [CallerMmsReportEventStaging<'_, 'binding, 'value>],
    ) -> Result<
        impl ExactSizeIterator<
            Item = CallerMmsReportEventTarget<'a, 'slots, 'name, 'memory, 'a, 'binding, 'value>,
        > + 'a,
        Error,
    > {
        if staging.len() != self.endpoints.len() {
            return Err(Error::Workspace);
        }
        self.validate_event_context(context)?;
        Ok(self
            .endpoints
            .iter_mut()
            .zip(staging)
            .map(|(endpoint, events)| {
                CallerMmsReportEventTarget::new(&mut *endpoint.runtime, events.reborrow())
                    .with_service_binding(endpoint.binding)
            }))
    }

    /// Resolve the expected DataSet generation for each original RCB, in endpoint order.
    /// The registry checks the current association's visibility. The installed DatSet name
    /// and original change-window cardinality must match before any output slot changes.
    /// The output borrows only the registry, so it can be used while lending event targets.
    /// Publication still validates model lineage and projected members.
    ///
    /// # Errors
    /// Incorrect cardinality/context, stale or inaccessible identities, or a mismatched
    /// original DatSet name or member count. All output slots are preserved on refusal.
    /// # Panics
    /// Only if a repeated lookup contradicts preflight while the registry is immutably borrowed.
    pub fn bind_event_sources_into<'registry>(
        &self,
        context: CallerMmsRcbServiceContext,
        registry: &'registry CallerNamedListRegistry<'_, '_>,
        identities: &[CallerNamedListIdentity],
        output: &mut [Option<CallerMmsBoundDataSet<'registry>>],
    ) -> Result<(), Error> {
        if identities.len() != self.endpoints.len() || output.len() != self.endpoints.len() {
            return Err(Error::Workspace);
        }
        self.validate_event_context(context)?;
        let resolve = |identity| registry.bind(identity, context.association.id);
        for (endpoint, &identity) in self.endpoints.iter().zip(identities) {
            resolve(identity)
                .and_then(|source| {
                    source.validate_mapped_reference(
                        endpoint.binding.data_set,
                        endpoint.runtime.changes().member_count(),
                    )
                })
                .map_err(|error| {
                    Error::Runtime(CallerMmsReportRuntimeError::Provenance(
                        CallerMmsReportProvenanceError::Dataset(error),
                    ))
                })?;
        }
        for (slot, &identity) in output.iter_mut().zip(identities) {
            *slot = Some(resolve(identity).expect("original registry is immutably borrowed"));
        }
        Ok(())
    }

    fn validate_event_context(&self, context: CallerMmsRcbServiceContext) -> Result<(), Error> {
        if !self.endpoints.is_empty() {
            self.service_limits()?;
        }
        if self.endpoints.iter().any(|endpoint| {
            endpoint.context.association != context.association
                || endpoint.context.now != context.now
        }) {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
