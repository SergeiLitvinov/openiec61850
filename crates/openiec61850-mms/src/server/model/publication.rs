//! Explicit local model lineage and synchronous publication over actual borrowed owners.
use super::{CallerMmsModel, CallerMmsModelError, validate_rows};
use crate::{
    caller_ied::report::CallerReportOutbox,
    runner::CallerMmsEngineeringLease,
    server::{CallerBrcbReportRuntime, CallerMmsLogControl, CallerMmsReportRuntime},
};

/// Local model lineage. Not a wire ConfRev, authentication identity or remote snapshot token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsModelVersion {
    /// Caller-selected nonzero namespace; never reuse it for unrelated/reinitialized storage.
    pub namespace: u64,
    /// Nonwrapping publication generation, starting at one.
    pub generation: u64,
}
mod detached {
    pub trait Sealed {}
}
/// A detached model-bound endpoint borrowed throughout publication.
pub trait CallerMmsDetachedService: detached::Sealed {
    /// True once all pending control information or private edit ownership has been released.
    fn engineering_idle(&self) -> bool;
}
use crate::server::{
    control_service::CallerMmsControlService, setting_group::CallerMmsSettingGroup,
};
impl detached::Sealed for CallerMmsControlService<'_, '_> {}
impl CallerMmsDetachedService for CallerMmsControlService<'_, '_> {
    fn engineering_idle(&self) -> bool {
        self.check_engineering_idle().is_ok()
    }
}
impl detached::Sealed for CallerMmsSettingGroup<'_, '_, '_, '_> {}
impl CallerMmsDetachedService for CallerMmsSettingGroup<'_, '_, '_, '_> {
    fn engineering_idle(&self) -> bool {
        !self.core().state().has_edit()
    }
}
/// Original producer/queue retained immutably through the complete publication call.
/// Include every affected consumer, including shared queues and disconnected BRCB history.
pub enum CallerMmsModelConsumer<'a, 'slots, 'name, 'memory> {
    /// Borrow an actual detached CO or SGCB, including an expired edit awaiting explicit release.
    Detached(&'a dyn CallerMmsDetachedService),
    /// Remote reporting and local buffering must be stopped, with no retained BufTm changes.
    Report(&'a CallerMmsReportRuntime<'slots, 'name, 'memory>),
    /// Must be disabled; retained journal entries are immutable historical observations.
    Log(&'a CallerMmsLogControl),
    /// Must be empty; queued encoded packets are never implicitly discarded.
    Outbox(&'a CallerReportOutbox<'slots, 'memory>),
    /// Must be disabled with empty retained history; explicitly drain/purge before publication.
    Buffered(&'a CallerBrcbReportRuntime<'slots, 'memory>),
    /// Explicitly retain disabled self-contained logical records and original source proofs.
    /// No history/control/cursor/proof is rewritten. Original history capture provenance gates
    /// still reject a changed source; this admission alone never permits a new capture epoch.
    RetainedBuffered(&'a CallerBrcbReportRuntime<'slots, 'memory>),
}
impl CallerMmsModelConsumer<'_, '_, '_, '_> {
    fn quiescent(&self) -> bool {
        match self {
            Self::Detached(service) => service.engineering_idle(),
            Self::Report(runtime) => {
                !runtime.clock().is_enabled()
                    && !runtime.clock().is_buffering()
                    && runtime.changes().pending_count() == 0
            }
            Self::Log(control) => !control.enabled(),
            Self::Outbox(queue) => queue.is_empty(),
            Self::Buffered(runtime) => !runtime.enabled() && runtime.history().is_empty(),
            Self::RetainedBuffered(runtime) => !runtime.enabled(),
        }
    }
}
/// Local publication refusal; models, producer state, queues and application bytes are preserved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsModelPublicationError {
    /// Missing/zero/different lineage, or candidate already belongs to a published lineage.
    Namespace,
    /// Current generation is exhausted; it is never reset or wrapped.
    Exhausted,
    /// Empty source leases, zero maximum or a source/consumer array exceeds that bound.
    Owners,
    /// One original producer/queue is still active or retains work.
    Consumer {
        /// Position in the original supplied consumer array.
        index: usize,
    },
    /// Candidate cannot satisfy the original live model's registration quotas.
    Model(CallerMmsModelError),
}
impl core::fmt::Display for CallerMmsModelPublicationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "model publication: {self:?}")
    }
}
impl core::error::Error for CallerMmsModelPublicationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Model(error) => Some(error),
            _ => None,
        }
    }
}
impl CallerMmsModel<'_, '_, '_, '_> {
    pub(in crate::server) fn next_publication_version(
        &self,
        candidate: &Self,
    ) -> Result<CallerMmsModelVersion, CallerMmsModelPublicationError> {
        use CallerMmsModelPublicationError as Error;
        let old = self.version.ok_or(Error::Namespace)?;
        if candidate.version.is_some() {
            return Err(Error::Namespace);
        }
        Ok(CallerMmsModelVersion {
            namespace: old.namespace,
            generation: old.generation.checked_add(1).ok_or(Error::Exhausted)?,
        })
    }
    /// Enable local version checks before creating CO/SGCB bindings. Idempotent for the same
    /// namespace; an unrelated namespace cannot replace it. Existing unversioned bindings
    /// become stale. Application namespaces must be unique across storage reinitialization.
    /// # Errors
    /// Zero namespace or a different already enabled namespace; nothing changes on refusal.
    pub fn enable_versioning(
        &mut self,
        namespace: u64,
    ) -> Result<CallerMmsModelVersion, CallerMmsModelPublicationError> {
        if namespace == 0
            || self
                .version
                .is_some_and(|version| version.namespace != namespace)
        {
            return Err(CallerMmsModelPublicationError::Namespace);
        }
        let version = *self.version.get_or_insert(CallerMmsModelVersion {
            namespace,
            generation: 1,
        });
        Ok(version)
    }
    /// Current local model lineage, if explicitly enabled; no allocation or remote assertion.
    pub const fn version(&self) -> Option<CallerMmsModelVersion> {
        self.version
    }

    /// Publish an independently attached unversioned candidate by exchanging row owners.
    /// All preflight completes before any mutation. The live quotas remain unchanged; candidate
    /// receives the retired rows, original quotas and old version for explicit reclamation.
    /// Current CO/SGCB bindings reject the new version; rebuild dependent services before resuming.
    /// Retired bindings may still be used with the separately retained old model, never as new ones.
    /// Include all affected original locally drained connections and producers/queues. Immutable
    /// leases prevent pumping, enabling or enqueueing during this synchronous call. Application
    /// engineering must ensure complete owner mapping, device/kernel/peer drain, stop other source
    /// producers, and rebuild/revalidate datasets, control/settings reservations and engineering
    /// catalogs before resuming; this API does not infer their identity or a remote drain barrier.
    /// No allocation, I/O, callback, history purge or pending-result discard occurs.
    /// ```compile_fail
    /// use openiec61850_mms::{server::CallerMmsModel, variable_access::ObjectName};
    /// fn retained_value<'r, 'n, 's, 'm>(model: &mut CallerMmsModel<'r, 'n, 's, 'm>, candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>) {
    ///     let old = model.get(ObjectName::VmdSpecific(b"value")).unwrap().encoded();
    ///     let _ = model.publish_drained(candidate, &[], &[], 1);
    ///     assert!(!old.is_empty());
    /// }
    /// ```
    /// # Errors
    /// Namespace/candidate/version, owner bound, busy consumer or complete row quota failure.
    pub fn publish_drained(
        &mut self,
        candidate: &mut Self,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
        maximum_owners: usize,
    ) -> Result<CallerMmsModelVersion, CallerMmsModelPublicationError> {
        use CallerMmsModelPublicationError as Error;
        let version = self.next_publication_version(candidate)?;
        let old = self.version.ok_or(Error::Namespace)?;
        if maximum_owners == 0
            || transports.is_empty()
            || transports.len() > maximum_owners
            || consumers.len() > maximum_owners
        {
            return Err(Error::Owners);
        }
        for (index, consumer) in consumers.iter().enumerate() {
            if !consumer.quiescent() {
                return Err(Error::Consumer { index });
            }
        }
        validate_rows(candidate.rows, self.limits).map_err(Error::Model)?;
        core::mem::swap(&mut self.rows, &mut candidate.rows);
        candidate.limits = self.limits;
        candidate.version = Some(old);
        self.version = Some(version);
        Ok(version)
    }
}
#[cfg(test)]
mod tests {
    use super::super::CallerMmsModelLimits;
    use super::*;
    #[test]
    fn lineage_exhaustion_and_published_candidates_preserve_both_models() {
        let mut rows = [];
        let mut proposed = [];
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let mut candidate =
            CallerMmsModel::attach(&mut proposed, CallerMmsModelLimits::default()).unwrap();
        model.version = Some(CallerMmsModelVersion {
            namespace: 1,
            generation: u64::MAX,
        });
        assert_eq!(
            model.publish_drained(&mut candidate, &[], &[], 1),
            Err(CallerMmsModelPublicationError::Exhausted)
        );
        assert_eq!(model.version().unwrap().generation, u64::MAX);
        assert_eq!(candidate.version(), None);
        model.version.as_mut().unwrap().generation = 1;
        candidate.enable_versioning(2).unwrap();
        assert_eq!(
            model.publish_drained(&mut candidate, &[], &[], 1),
            Err(CallerMmsModelPublicationError::Namespace)
        );
        assert_eq!(model.version().unwrap().namespace, 1);
        assert_eq!(candidate.version().unwrap().namespace, 2);
    }
}
