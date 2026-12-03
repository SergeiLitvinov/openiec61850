//! Largest definitions first guarantee feasible threshold-capacity placement without allocation.
use super::{
    CallerNamedListBatchError, CallerNamedListError, CallerNamedListIdentity,
    CallerNamedListPreparedBatch, Kind,
};
impl CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    pub(super) fn place_definitions(&mut self) -> Result<(), CallerNamedListBatchError> {
        while let Some(index) = (0..self.workspace.len())
            .filter(|&index| {
                self.workspace[index]
                    .staged
                    .is_some_and(|s| s.kind != Kind::Remove && s.identity.is_none())
            })
            .max_by_key(|&index| (self.workspace[index].length, core::cmp::Reverse(index)))
        {
            let mut staged = self.workspace[index].staged.expect("staged definition");
            let required = self.workspace[index].length;
            let preferred = staged
                .original
                .filter(|&target| self.available(target, required));
            let target = preferred.or_else(|| {
                (0..self.registry.slots.len())
                    .filter(|&target| self.available(target, required))
                    .min_by_key(|&target| (self.registry.slots[target].capacity(), target))
            });
            let Some(target) = target else {
                if let Some(original) = staged.original
                    && self.registry.slots[original].generation == u64::MAX
                {
                    return Err(CallerNamedListBatchError::Generation { slot: original });
                }
                return Err(CallerNamedListError::Storage { required }.into());
            };
            let generation = self.registry.slots[target]
                .generation
                .checked_add(1)
                .ok_or(CallerNamedListBatchError::Generation { slot: target })?;
            staged.target = target;
            staged.identity = Some(CallerNamedListIdentity {
                namespace: self.namespace,
                slot: target,
                generation,
            });
            self.workspace[index].staged = Some(staged);
        }
        Ok(())
    }
    fn available(&self, target: usize, required: usize) -> bool {
        let slot = &self.registry.slots[target];
        let released = self
            .workspace
            .iter()
            .any(|item| item.staged.is_some_and(|s| s.original == Some(target)));
        let reserved = self.workspace.iter().any(|item| {
            item.staged
                .is_some_and(|s| s.identity.is_some() && s.target == target)
        });
        (slot.length == 0 || released)
            && slot.generation != u64::MAX
            && slot.capacity() >= required
            && !reserved
    }
}
