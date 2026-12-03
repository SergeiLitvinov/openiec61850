//! Borrow the fully checked final overlay while original owners stay exclusively prepared.
use super::{
    CallerMmsBoundDataSet, CallerNamedList, CallerNamedListBatchError, CallerNamedListBindingError,
    CallerNamedListError, CallerNamedListIdentity, CallerNamedListPreparedBatch, Kind,
    variable_access, view,
};
/// Borrowed engineering preview of a proposed final definition. It is not a live registry
/// binding and deliberately provides no named publication/poll methods before commit.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListProjected<'a> {
    identity: CallerNamedListIdentity,
    list: CallerNamedList<'a>,
}
impl<'a> CallerNamedListProjected<'a> {
    /// Proposed local identity, live only after successful commit.
    pub const fn identity(self) -> CallerNamedListIdentity {
        self.identity
    }
    /// Proposed complete name/member/deletion/ownership engineering.
    pub const fn list(self) -> CallerNamedList<'a> {
        self.list
    }
    /// Use the original pure mapped-reference/member validator without publishing a live binding.
    /// # Errors
    /// Different exact mapped name/scope or member count; no state changes.
    pub fn validate_mapped_reference(
        self,
        reference: &str,
        members: usize,
    ) -> Result<(), CallerNamedListBindingError> {
        CallerMmsBoundDataSet {
            identity: self.identity,
            list: self.list,
        }
        .validate_mapped_reference(reference, members)
    }
}
impl CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    pub(super) fn final_at(
        &self,
        index: usize,
    ) -> Result<Option<(CallerNamedListIdentity, CallerNamedList<'_>)>, CallerNamedListBatchError>
    {
        if let Some(item) = self.workspace.iter().find(|item| {
            item.staged
                .is_some_and(|s| s.kind != Kind::Remove && s.target == index)
        }) {
            let staged = item.staged.expect("staged definition");
            let definition = variable_access::decode_define_named_variable_list_request_borrowed(
                &item.bytes[..item.length],
                self.registry.limits.definitions,
            )
            .map_err(CallerNamedListError::Codec)?
            .1;
            return Ok(Some((
                staged.identity.expect("placed definition"),
                CallerNamedList {
                    definition,
                    owner: staged.owner,
                    deletable: staged.deletable,
                },
            )));
        }
        if self
            .workspace
            .iter()
            .any(|item| item.staged.is_some_and(|s| s.original == Some(index)))
        {
            return Ok(None);
        }
        let Some(slot) = self.registry.slots.get(index) else {
            return Ok(None);
        };
        Ok(view(slot, self.registry.limits)?.map(|list| {
            (
                CallerNamedListIdentity {
                    namespace: self.namespace,
                    slot: index,
                    generation: slot.generation,
                },
                list,
            )
        }))
    }
    /// Bind a proposed final identity, including unchanged definitions. A replaced/removed
    /// original identity is stale even before commit in this projected view. This is engineering
    /// validation only; the proposed definition becomes live only after successful commit.
    /// # Errors
    /// Wrong namespace/version, removed/invisible definition, actual final model projection or
    /// shared codec invariant failure. Unchanged previously unbound lists are checked too.
    pub fn bind_final(
        &self,
        identity: CallerNamedListIdentity,
        association: u64,
    ) -> Result<CallerNamedListProjected<'_>, CallerNamedListBatchError> {
        if identity.namespace != self.namespace {
            return Err(CallerNamedListBindingError::Stale.into());
        }
        let (actual, list) = self
            .final_at(identity.slot)?
            .ok_or(CallerNamedListBindingError::Stale)?;
        if identity != actual {
            return Err(CallerNamedListBindingError::Stale.into());
        }
        if list.owner.is_some_and(|owner| owner != association) {
            return Err(CallerNamedListError::NotFound.into());
        }
        self.model
            .validate(list.definition.variables, self.projection)
            .map_err(CallerNamedListError::Model)?;
        Ok(CallerNamedListProjected { identity, list })
    }
}
