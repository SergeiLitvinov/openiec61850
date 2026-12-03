//! Stage through the original codec, select final physical slots, validate projected quotas.
use super::{
    CallerMmsModel, CallerMmsReadLimits, CallerNamedListBatchError, CallerNamedListError,
    CallerNamedListPreparedBatch, CallerNamedListUpdate, Kind, Staged, quota, variable_access,
};
impl CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    pub(super) fn stage(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        updates: &[CallerNamedListUpdate<'_>],
        limits: CallerMmsReadLimits,
    ) -> Result<(), CallerNamedListBatchError> {
        for (index, update) in updates.iter().enumerate() {
            let (kind, expected, association, proposed) = match *update {
                CallerNamedListUpdate::Define {
                    definition,
                    owner,
                    deletable,
                } => (Kind::Define, None, 0, Some((definition, owner, deletable))),
                CallerNamedListUpdate::Replace {
                    expected,
                    association,
                    definition,
                    owner,
                    deletable,
                } => (
                    Kind::Replace,
                    Some(expected),
                    association,
                    Some((definition, owner, deletable)),
                ),
                CallerNamedListUpdate::Remove {
                    expected,
                    association,
                } => (Kind::Remove, Some(expected), association, None),
            };
            let target = if let Some(expected) = expected {
                self.registry.bind(expected, association)?;
                if let Some(first) = self.workspace[..index].iter().position(|slot| {
                    slot.staged
                        .is_some_and(|s| s.original == Some(expected.slot))
                }) {
                    return Err(CallerNamedListBatchError::DuplicateTarget {
                        first,
                        second: index,
                    });
                }
                expected.slot
            } else {
                usize::MAX
            };
            let mut staged = Staged {
                kind,
                original: expected.map(|_| target),
                target: usize::MAX,
                owner: None,
                deletable: false,
                members: 0,
                identity: None,
            };
            if let Some((definition, owner, deletable)) = proposed {
                let required = self.registry.definition_size(definition, owner)?;
                model
                    .measure_read_response(0, definition.variables, limits)
                    .map_err(CallerNamedListError::Model)?;
                if self.workspace[index].bytes.len() < required {
                    return Err(CallerNamedListError::Storage { required }.into());
                }
                let used = variable_access::encode_define_named_variable_list_request_into(
                    0,
                    definition,
                    self.registry.limits.definitions,
                    self.workspace[index].bytes,
                )
                .map_err(CallerNamedListError::Codec)?;
                self.workspace[index].length = used;
                staged.owner = owner;
                staged.deletable = deletable;
                staged.members = definition.variables.len();
            }
            self.workspace[index].staged = Some(staged);
        }
        Ok(())
    }
    pub(super) fn validate_final(&self) -> Result<(), CallerNamedListBatchError> {
        let mut lists = 0usize;
        let mut members = 0usize;
        for index in 0..self.registry.slots.len() {
            let Some((_, list)) = self.final_at(index)? else {
                continue;
            };
            lists = lists
                .checked_add(1)
                .ok_or(CallerNamedListError::InvalidMetadata)?;
            members = members
                .checked_add(list.definition.variables.len())
                .ok_or(CallerNamedListError::InvalidMetadata)?;
            let mut owned = 1usize;
            for previous in 0..index {
                let Some((_, prior)) = self.final_at(previous)? else {
                    continue;
                };
                if list.definition.name == prior.definition.name && list.owner == prior.owner {
                    return Err(CallerNamedListError::AlreadyExists.into());
                }
                if list.owner.is_some() && list.owner == prior.owner {
                    owned += 1;
                }
            }
            if list.owner.is_some() {
                quota(
                    owned,
                    self.registry.limits.max_per_association,
                    "association lists",
                )?;
            }
        }
        quota(lists, self.registry.limits.max_lists, "lists")?;
        quota(
            members,
            self.registry.limits.max_total_members,
            "total members",
        )?;
        Ok(())
    }
}
