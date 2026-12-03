//! Caller-memory final-state engineering transactions, independent of remote Define/Delete.
use super::{
    BorrowedNamedVariableList, CallerMmsBoundDataSet, CallerNamedList, CallerNamedListBindingError,
    CallerNamedListError, CallerNamedListIdentity, CallerNamedListRegistry, quota, variable_access,
    view,
};
use crate::server::{CallerMmsModel, CallerMmsReadLimits};
// Sealed original-model preflight, retaining its immutable borrow without extra public row
// lifetimes. No application implementation/callback can be supplied through this trait object.
trait BatchModel {
    fn validate(
        &self,
        variables: crate::variable_access::BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
    ) -> Result<usize, crate::server::CallerMmsModelError>;
}
impl BatchModel for CallerMmsModel<'_, '_, '_, '_> {
    fn validate(
        &self,
        variables: crate::variable_access::BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
    ) -> Result<usize, crate::server::CallerMmsModelError> {
        self.measure_read_response(0, variables, limits)
    }
}
#[cfg(test)]
mod edges;
mod placement;
mod preflight;
mod projected;
pub use projected::CallerNamedListProjected;
mod detached;
// Allows the private graph coordinator to transfer registry ownership without unsafe moves
// from a Drop type. The public prepared batch still pins its original model until consumed.
struct RegistryOwner<'a, 'slots, 'memory>(Option<&'a mut CallerNamedListRegistry<'slots, 'memory>>);
impl<'slots, 'memory> core::ops::Deref for RegistryOwner<'_, 'slots, 'memory> {
    type Target = CallerNamedListRegistry<'slots, 'memory>;
    fn deref(&self) -> &Self::Target {
        self.0.as_deref().expect("prepared registry owner")
    }
}
impl core::ops::DerefMut for RegistryOwner<'_, '_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_deref_mut().expect("prepared registry owner")
    }
}

/// One trusted local engineering operation. Replace/remove require the exact original version
/// and visibility association. They may update protected static definitions: remote management
/// policy is deliberately unchanged. Admit authorization and engineering quiescence externally.
#[derive(Clone, Copy, Debug)]
pub enum CallerNamedListUpdate<'a> {
    /// Create a new exact scoped name in the final registry.
    Define {
        /// Complete definition, copied during preparation.
        definition: BorrowedNamedVariableList<'a>,
        /// Explicit scoped ownership.
        owner: Option<u64>,
        /// Resulting local deletion policy.
        deletable: bool,
    },
    /// Replace one original slot; the final name/owner may change after final uniqueness checks.
    Replace {
        /// Exact original definition version.
        expected: CallerNamedListIdentity,
        /// Original visibility identity.
        association: u64,
        /// Complete proposed definition.
        definition: BorrowedNamedVariableList<'a>,
        /// Resulting scoped ownership.
        owner: Option<u64>,
        /// Resulting local deletion policy.
        deletable: bool,
    },
    /// Remove one exact original slot; its generation is preserved, never reset.
    Remove {
        /// Exact original definition version.
        expected: CallerNamedListIdentity,
        /// Original visibility identity.
        association: u64,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Define,
    Replace,
    Remove,
}
#[derive(Clone, Copy, Debug)]
struct Staged {
    kind: Kind,
    original: Option<usize>,
    target: usize,
    owner: Option<u64>,
    deletable: bool,
    members: usize,
    identity: Option<CallerNamedListIdentity>,
}
/// One independent external byte buffer for staging a complete definition before any commit.
/// Remove uses no bytes. Spare bytes may change during preparation, never the live registry.
#[derive(Debug)]
pub struct CallerNamedListUpdateSlot<'memory> {
    bytes: &'memory mut [u8],
    length: usize,
    staged: Option<Staged>,
}
impl<'memory> CallerNamedListUpdateSlot<'memory> {
    /// Begin with empty staging metadata without clearing application bytes.
    pub const fn new(bytes: &'memory mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            staged: None,
        }
    }
}
/// Preparation/composition failure; originals and output identities are unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerNamedListBatchError {
    /// Original definition/model/namespace/visibility validation refused.
    Binding(CallerNamedListBindingError),
    /// Caller slot/output workspace is too short, or explicit batch maximum exceeded.
    Workspace {
        /// Complete required count.
        required: usize,
    },
    /// Two replace/remove requests target the same original slot.
    DuplicateTarget {
        /// Earlier update position.
        first: usize,
        /// Repeated update position.
        second: usize,
    },
    /// This slot's next generation cannot be represented; never wrap/revive an identity.
    Generation {
        /// Original slot.
        slot: usize,
    },
}
impl core::fmt::Display for CallerNamedListBatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Binding(e) => e.fmt(f),
            Self::Workspace { required } => {
                write!(f, "named-list batch requires {required} workspace entries")
            }
            Self::DuplicateTarget { first, second } => write!(
                f,
                "updates {first} and {second} target the same original list"
            ),
            Self::Generation { slot } => write!(f, "named-list slot {slot} generation exhausted"),
        }
    }
}
impl core::error::Error for CallerNamedListBatchError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        if let Self::Binding(e) = self {
            Some(e)
        } else {
            None
        }
    }
}
impl From<CallerNamedListError> for CallerNamedListBatchError {
    fn from(error: CallerNamedListError) -> Self {
        Self::Binding(error.into())
    }
}
impl From<CallerNamedListBindingError> for CallerNamedListBatchError {
    fn from(error: CallerNamedListBindingError) -> Self {
        Self::Binding(error)
    }
}
/// Fully staged final registry holding exclusive original owners and external staging slots.
/// Dropping aborts without changing original bytes, metadata or generations. Immutable projected
/// bindings prevent commit while borrowed. Commit has no codecs, callbacks, allocation or I/O.
/// The actual model remains immutably borrowed until abort/commit; its values cannot invalidate
/// prepared selections between projection preflight and final publication.
/// ```compile_fail,E0502
/// use openiec61850_mms::server::*;
/// fn cannot_change_prepared_model(
///     model: &mut CallerMmsModel<'_, '_, '_, '_>,
///     registry: &mut CallerNamedListRegistry<'_, '_>,
///     scratch: &mut [CallerNamedListUpdateSlot<'_>],
/// ) {
///     let prepared = registry.prepare_update_batch(
///         &*model, &[], CallerMmsReadLimits::default(), 64, scratch,
///     ).unwrap();
///     model.write_atomic(&[]).unwrap();
///     prepared.commit_into(&mut []).unwrap();
/// }
/// ```
/// Only the internal synchronous model coordinator can release the prepared model borrow.
/// ```compile_fail,E0624
/// use openiec61850_mms::server::*;
/// fn cannot_detach(model: &CallerMmsModel<'_, '_, '_, '_>, registry: &mut CallerNamedListRegistry<'_, '_>, scratch: &mut [CallerNamedListUpdateSlot<'_>]) {
///     let prepared = registry.prepare_update_batch(model, &[], CallerMmsReadLimits::default(), 1, scratch).unwrap();
///     let _ = prepared.detach();
/// }
/// ```
pub struct CallerNamedListPreparedBatch<'registry, 'slots, 'memory, 'model, 'work, 'staging> {
    registry: RegistryOwner<'registry, 'slots, 'memory>,
    workspace: &'work mut [CallerNamedListUpdateSlot<'staging>],
    namespace: u64,
    model: &'model dyn BatchModel,
    projection: CallerMmsReadLimits,
}
impl<'slots, 'memory> CallerNamedListRegistry<'slots, 'memory> {
    /// Prepare a complete final registry, including create/replace/remove, with no live mutation.
    /// Checks actual model projections, original versions, final scoped uniqueness/member/list/
    /// per-owner quotas, nonwrapping generations and all staging/original capacities. Definitions
    /// are encoded into external slots before admission; removed slots may be reused by creates.
    /// Explicit maximum must be positive. Empty batches permit control-only composition.
    /// This local administrative API can replace/remove protected static lists; it is not a
    /// remote service and supplies no authorization, source provenance or automatic quiescence.
    /// # Errors
    /// Any source/model/version/final-state/workspace/quota/storage failure; original owners
    /// remain unchanged. Used staging bytes may change, but metadata is cleared on every exit.
    pub fn prepare_update_batch<'registry, 'model, 'work, 'staging>(
        &'registry mut self,
        model: &'model CallerMmsModel<'_, '_, '_, '_>,
        updates: &[CallerNamedListUpdate<'_>],
        limits: CallerMmsReadLimits,
        maximum: usize,
        workspace: &'work mut [CallerNamedListUpdateSlot<'staging>],
    ) -> Result<
        CallerNamedListPreparedBatch<'registry, 'slots, 'memory, 'model, 'work, 'staging>,
        CallerNamedListBatchError,
    > {
        if maximum == 0 || updates.len() > maximum || workspace.len() < updates.len() {
            return Err(CallerNamedListBatchError::Workspace {
                required: updates.len().max(1),
            });
        }
        let namespace = self
            .namespace
            .ok_or(CallerNamedListBindingError::Namespace)?;
        let mut batch = CallerNamedListPreparedBatch {
            registry: RegistryOwner(Some(self)),
            workspace: &mut workspace[..updates.len()],
            namespace,
            model,
            projection: limits,
        };
        batch.stage(model, updates, limits)?;
        batch.place_definitions()?;
        batch.validate_final()?;
        Ok(batch)
    }
}
impl CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    /// Number of original update positions; output identity order follows this order.
    pub fn len(&self) -> usize {
        self.workspace.len()
    }
    /// Whether this is a control-only/no-definition transaction.
    pub fn is_empty(&self) -> bool {
        self.workspace.is_empty()
    }
    /// Proposed identity at one update position; remove returns None. This identity becomes live
    /// only after commit and is not an authorization capability. Out-of-range refuses.
    /// # Errors
    /// Invalid update index; no original/staging/output change.
    pub fn identity_at(
        &self,
        index: usize,
    ) -> Result<Option<CallerNamedListIdentity>, CallerNamedListBatchError> {
        self.workspace
            .get(index)
            .and_then(|s| s.staged)
            .map(|s| s.identity)
            .ok_or(CallerNamedListBatchError::Workspace {
                required: index.saturating_add(1),
            })
    }
    /// Borrow an original current definition for coordinated lifecycle validation.
    /// # Errors
    /// Original namespace/version/visibility failure; no final-state substitution.
    pub fn bind_original(
        &self,
        identity: CallerNamedListIdentity,
        association: u64,
    ) -> Result<CallerMmsBoundDataSet<'_>, CallerNamedListBindingError> {
        self.registry.bind(identity, association)
    }
    /// Commit copied definitions/metadata and return one identity per update, None for removal.
    /// Every capacity refusal preserves the entire output and live registry; success preserves
    /// the output tail. No failure/codec/callback can occur after the first live mutation.
    /// # Errors
    /// Identity output shorter than the complete batch; consuming refusal aborts preparation.
    /// # Panics
    /// Only if private staged metadata violates successful preparation; safe public operations
    /// retain the exclusive original owners and maintain this invariant.
    pub fn commit_into(
        self,
        output: &mut [Option<CallerNamedListIdentity>],
    ) -> Result<usize, CallerNamedListBatchError> {
        if output.len() < self.len() {
            return Err(CallerNamedListBatchError::Workspace {
                required: self.len(),
            });
        }
        Ok(self.detach().commit(output))
    }
}
impl Drop for CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        for slot in self.workspace.iter_mut() {
            slot.length = 0;
            slot.staged = None;
        }
    }
}
