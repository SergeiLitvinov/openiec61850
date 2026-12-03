//! Explicit exclusive journal capability; legacy read-only service construction is unchanged.
use super::{
    CallerJournalStore, CallerMmsLcbAccessPolicy, CallerMmsLcbBinding, CallerMmsLcbGroupService,
    CallerMmsLcbService, CallerMmsLcbServiceContext, CallerMmsLcbServiceError as Error,
    CallerMmsLcbServiceWorkspace, ServerServiceLimits,
};
use crate::server::{
    CallerMmsBoundDataSet, CallerMmsJournalRecord, CallerMmsLogEventTarget,
    CallerMmsReportEventStaging, CallerNamedListBindingError, CallerNamedListIdentity,
    CallerNamedListRegistry,
};

pub(super) enum Journal<'a, 'name, 'slots, 'memory> {
    Read(&'a CallerJournalStore<'name, 'slots, 'memory>),
    Exclusive(&'a mut CallerJournalStore<'name, 'slots, 'memory>),
}
impl<'n, 's, 'm> core::ops::Deref for Journal<'_, 'n, 's, 'm> {
    type Target = CallerJournalStore<'n, 's, 'm>;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Read(store) => store,
            Self::Exclusive(store) => store,
        }
    }
}
impl<'n, 's, 'm> Journal<'_, 'n, 's, 'm> {
    fn exclusive(&mut self) -> Option<&mut CallerJournalStore<'n, 's, 'm>> {
        match self {
            Self::Exclusive(store) => Some(store),
            Self::Read(_) => None,
        }
    }
}
impl<'a, 'n, 's, 'm, 'b, 'w, P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'w, P>
{
    /// Attach an original exclusive journal for alternating MMS and local publication.
    /// Uses the same constructor validation, policies, wire handlers and control/history.
    /// No records, counters, clocks, bindings or ownership are inferred or reset.
    /// Legacy `new` retains read-only history access and cannot lend a mutable journal.
    /// An administrative read-only rebind/catalog selection releases this capability;
    /// publication then refuses until an exclusive service is explicitly reconstructed.
    /// # Errors
    /// The original binding, journal-name or control profile validation fails.
    pub fn new_exclusive(
        control: &'a mut crate::server::CallerMmsLogControl,
        journal: &'a mut CallerJournalStore<'n, 's, 'm>,
        binding: CallerMmsLcbBinding<'b>,
        context: CallerMmsLcbServiceContext,
        workspace: CallerMmsLcbServiceWorkspace<'w>,
        policy: &'a mut P,
        limits: ServerServiceLimits,
    ) -> Result<Self, Error> {
        Self::attach(
            control,
            Journal::Exclusive(journal),
            binding,
            context,
            workspace,
            policy,
            &limits,
        )
    }
    /// Borrow original history for a local inspection or independently protected ReadJournal.
    /// No peer authorization is granted. End this view before lending publication owners.
    pub fn journal(&self) -> &CallerJournalStore<'n, 's, 'm> {
        &self.journal
    }

    // An exclusive loan exposes the original lower-level owners. Revalidate their current
    // binding/history before MMS disclosure; a caller may have used those public APIs directly.
    // Legacy immutable journal services retain their original validation cost and Sync traits.
    pub(super) fn validate_live(&self) -> Result<(), Error> {
        if matches!(self.journal, Journal::Exclusive(_)) {
            super::validate_endpoint(self.control, &self.journal, self.binding)?;
            super::metadata::validate_history(self.metadata, &self.journal)?;
        }
        Ok(())
    }

    fn validate_publication(
        &self,
        context: CallerMmsLcbServiceContext,
        record: Option<CallerMmsJournalRecord<'_>>,
    ) -> Result<(), Error> {
        if self.context.association != context.association
            || self.context.now != context.now
            || !matches!(self.journal, Journal::Exclusive(_))
            || record.is_some_and(|r| {
                self.metadata
                    .is_some_and(|p| !p.accepts(r.entry_id, r.time))
            })
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    /// Temporarily lend this same original control/journal to an existing process transaction.
    /// Context must match the original association/generation/time. Explicit metadata must
    /// accept a supplied record. Missing records remain valid for disabled/equal projections;
    /// original transaction admission refuses them if an enabled event actually fires.
    /// This does not authorize a peer, allocate, sample, invoke an actuator or observe time.
    /// Existing projection/capacity/identity/counter admission and rollback remain unchanged.
    /// # Errors
    /// Read-only journal, foreign context or incompatible explicit record metadata.
    /// ```compile_fail
    /// use openiec61850_mms::server::*;
    /// fn overlapping<P: CallerMmsLcbAccessPolicy>(
    ///     service: &mut CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>,
    ///     context: CallerMmsLcbServiceContext,
    ///     staging: CallerMmsReportEventStaging<'_, '_, '_>,
    /// ) {
    ///     let target = service.event_target(context, staging, None).unwrap();
    ///     let history = service.journal(); // The original journal is still lent exclusively.
    ///     drop((target, history));
    /// }
    /// ```
    pub fn event_target<'t, 'binding, 'value, 'record>(
        &'t mut self,
        context: CallerMmsLcbServiceContext,
        staging: CallerMmsReportEventStaging<'t, 'binding, 'value>,
        record: Option<CallerMmsJournalRecord<'record>>,
    ) -> Result<CallerMmsLogEventTarget<'t, 'n, 's, 'm, 'binding, 'value, 'record>, Error> {
        self.validate_live()?;
        self.validate_publication(context, record)?;
        self.lend_event_target(staging, record)
    }
    fn lend_event_target<'t, 'binding, 'value, 'record>(
        &'t mut self,
        staging: CallerMmsReportEventStaging<'t, 'binding, 'value>,
        record: Option<CallerMmsJournalRecord<'record>>,
    ) -> Result<CallerMmsLogEventTarget<'t, 'n, 's, 'm, 'binding, 'value, 'record>, Error> {
        let journal = self.journal.exclusive().ok_or(Error::Binding)?;
        Ok(CallerMmsLogEventTarget {
            control: &mut *self.control,
            staging,
            journal,
            record,
        })
    }
}
impl<'n, 's, 'm, P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, 'n, 's, 'm, '_, '_, P>>
{
    /// Resolve one expected DataSet generation per installed LCB, in endpoint order.
    /// Check association visibility, original DatSet, member count and LogRef before writing
    /// any output. Each LCB must have an exclusive journal or a current catalog destination.
    /// Returned sources borrow only the registry. Catalog journal views must still be
    /// dropped before constructing mutable routed publication targets.
    /// # Errors
    /// Incorrect cardinality, context, capability, source or journal. Output is preserved.
    /// # Panics
    /// Only if a repeated lookup contradicts preflight while the registry is immutably borrowed.
    pub fn bind_event_sources_into<'registry>(
        &self,
        context: CallerMmsLcbServiceContext,
        registry: &'registry CallerNamedListRegistry<'_, '_>,
        identities: &[CallerNamedListIdentity],
        output: &mut [Option<CallerMmsBoundDataSet<'registry>>],
    ) -> Result<(), Error> {
        if identities.len() != self.endpoints.len() || output.len() != self.endpoints.len() {
            return Err(Error::Workspace);
        }
        if !self.endpoints.is_empty() {
            self.validate()?;
        }
        let resolve = |identity| registry.bind(identity, context.association.id);
        for (endpoint, &identity) in self.endpoints.iter().zip(identities) {
            if endpoint.context.association != context.association
                || endpoint.context.now != context.now
                || (!matches!(endpoint.journal, Journal::Exclusive(_))
                    && !endpoint.has_current_destination())
            {
                return Err(Error::Binding);
            }
            resolve(identity)
                .and_then(|source| {
                    source.validate_lcb(endpoint.binding, endpoint.control, &endpoint.journal)
                })
                .map_err(|error| match error {
                    CallerNamedListBindingError::Registry(error) => Error::NamedList(error),
                    _ => Error::Binding,
                })?;
        }
        for (slot, &identity) in output.iter_mut().zip(identities) {
            *slot = Some(resolve(identity).expect("original registry is immutably borrowed"));
        }
        Ok(())
    }

    /// Lend every original exclusive LCB/journal in endpoint order, without a second engine.
    /// Complete group/context, staging/record cardinality and metadata admission precede
    /// the first loan. Each journal is exclusive; shared-journal catalogs keep their separate
    /// routed-owner profile. Empty groups require empty inputs and yield no targets.
    /// End the iterator and all yielded targets before resuming MMS on this group.
    /// No clock, control, journal or model state changes during construction or partial drop.
    /// # Errors
    /// Original group validation, short/excess inputs, read-only endpoint or metadata/context mismatch.
    /// # Panics
    /// Only if an exclusive original endpoint contradicts its complete immutable preflight.
    pub fn event_targets<'t, 'binding, 'value, 'record>(
        &'t mut self,
        context: CallerMmsLcbServiceContext,
        staging: &'t mut [CallerMmsReportEventStaging<'_, 'binding, 'value>],
        records: &'t [Option<CallerMmsJournalRecord<'record>>],
    ) -> Result<
        impl ExactSizeIterator<
            Item = CallerMmsLogEventTarget<'t, 'n, 's, 'm, 'binding, 'value, 'record>,
        > + 't,
        Error,
    > {
        if staging.len() != self.endpoints.len() || records.len() != self.endpoints.len() {
            return Err(Error::Workspace);
        }
        if !self.endpoints.is_empty() {
            self.validate()?;
        }
        for (endpoint, record) in self.endpoints.iter().zip(records) {
            endpoint.validate_publication(context, *record)?;
        }
        Ok(self.endpoints.iter_mut().zip(staging).zip(records).map(
            move |((endpoint, staging), record)| {
                endpoint
                    .lend_event_target(staging.reborrow(), *record)
                    .expect("complete original exclusive endpoint admission")
            },
        ))
    }
}
