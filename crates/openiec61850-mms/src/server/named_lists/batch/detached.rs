//! Private model-independent commit payload. Never returned by the public prepared-batch API.
use super::{
    CallerNamedListBatchError, CallerNamedListError, CallerNamedListIdentity,
    CallerNamedListPreparedBatch, CallerNamedListRegistry, CallerNamedListUpdateSlot,
};

pub(in crate::server) struct DetachedDefinitions<'registry, 'slots, 'memory, 'work, 'staging> {
    registry: &'registry mut CallerNamedListRegistry<'slots, 'memory>,
    workspace: &'work mut [CallerNamedListUpdateSlot<'staging>],
}
impl<'r, 's, 'm, 'w, 'b> CallerNamedListPreparedBatch<'r, 's, 'm, '_, 'w, 'b> {
    pub(in crate::server) fn validate_all_projections(
        &self,
    ) -> Result<(), CallerNamedListBatchError> {
        for index in 0..self.registry.slots.len() {
            if let Some((_, list)) = self.final_at(index)? {
                self.model
                    .validate(list.definition.variables, self.projection)
                    .map_err(CallerNamedListError::Model)?;
            }
        }
        Ok(())
    }
    // Only the synchronous original-model graph transaction may release this model borrow.
    // It holds both model owners exclusively until private commit; no public detached capability.
    pub(in crate::server) fn detach(mut self) -> DetachedDefinitions<'r, 's, 'm, 'w, 'b> {
        DetachedDefinitions {
            registry: self.registry.0.take().expect("prepared original registry"),
            workspace: core::mem::take(&mut self.workspace),
        }
    }
}
impl DetachedDefinitions<'_, '_, '_, '_, '_> {
    pub(in crate::server) fn commit(self, output: &mut [Option<CallerNamedListIdentity>]) -> usize {
        // Output capacity was preflighted by the owning transaction before any live mutation.
        for item in self.workspace.iter() {
            let staged = item.staged.expect("fully prepared definition");
            if let Some(original) = staged.original {
                self.registry.slots[original].clear();
            }
        }
        for (index, item) in self.workspace.iter().enumerate() {
            let staged = item.staged.expect("fully prepared definition");
            if let Some(identity) = staged.identity {
                let slot = &mut self.registry.slots[staged.target];
                slot.bytes[..item.length].copy_from_slice(&item.bytes[..item.length]);
                slot.length = item.length;
                slot.owner = staged.owner;
                slot.deletable = staged.deletable;
                slot.members = staged.members;
                slot.generation = identity.generation;
            }
            output[index] = staged.identity;
        }
        self.workspace.len()
    }
}
impl Drop for DetachedDefinitions<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        for slot in self.workspace.iter_mut() {
            slot.length = 0;
            slot.staged = None;
        }
    }
}
