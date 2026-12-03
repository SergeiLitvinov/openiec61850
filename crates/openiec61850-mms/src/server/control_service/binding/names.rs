//! Copy exact binding names independently of a reusable process-model row bank.
use super::{ControlBinding, ControlServiceError};
impl<'name> ControlBinding<'name> {
    /// Copy registered CO/CF names into independent caller storage. Reference/token bytes retain
    /// their original lifetime. This operation grants no authority and changes no endpoint.
    /// Capacity is checked before copying; successful output borrows the supplied memory.
    /// # Errors
    /// Insufficient aggregate name capacity; supplied memory remains unchanged on refusal.
    pub fn copy_names_into(self, memory: &'name mut [u8]) -> Result<Self, ControlServiceError> {
        use crate::variable_access::ObjectName;
        fn size(name: ObjectName<'_>) -> usize {
            match name {
                ObjectName::VmdSpecific(item) | ObjectName::AssociationSpecific(item) => item.len(),
                ObjectName::DomainSpecific { domain_id, item_id } => {
                    domain_id.len() + item_id.len()
                }
            }
        }
        #[allow(
            clippy::mut_mut,
            reason = "Advance exclusive caller storage while returning disjoint retained prefixes"
        )]
        fn bytes<'a>(input: &[u8], tail: &mut &'a mut [u8]) -> &'a [u8] {
            let (output, remaining) = core::mem::take(tail).split_at_mut(input.len());
            output.copy_from_slice(input);
            *tail = remaining;
            output
        }
        #[allow(
            clippy::mut_mut,
            reason = "Each retained domain/item consumes a disjoint caller-buffer prefix"
        )]
        fn name<'a>(input: ObjectName<'_>, tail: &mut &'a mut [u8]) -> ObjectName<'a> {
            match input {
                ObjectName::VmdSpecific(item) => ObjectName::VmdSpecific(bytes(item, tail)),
                ObjectName::AssociationSpecific(item) => {
                    ObjectName::AssociationSpecific(bytes(item, tail))
                }
                ObjectName::DomainSpecific { domain_id, item_id } => ObjectName::DomainSpecific {
                    domain_id: bytes(domain_id, tail),
                    item_id: bytes(item_id, tail),
                },
            }
        }
        let binding = self;
        let required = [
            Some(binding.oper),
            Some(binding.model),
            binding.sbo,
            binding.sbow,
            binding.cancel,
        ]
        .into_iter()
        .flatten()
        .try_fold(0usize, |sum, name| sum.checked_add(size(name)))
        .ok_or(ControlServiceError::Schema)?;
        if memory.len() < required {
            return Err(ControlServiceError::Capacity { required });
        }
        let mut tail = memory;
        Ok(super::ControlBinding {
            oper: name(binding.oper, &mut tail),
            model: name(binding.model, &mut tail),
            sbo: binding.sbo.map(|n| name(n, &mut tail)),
            sbow: binding.sbow.map(|n| name(n, &mut tail)),
            cancel: binding.cancel.map(|n| name(n, &mut tail)),
            ..binding
        })
    }
}
