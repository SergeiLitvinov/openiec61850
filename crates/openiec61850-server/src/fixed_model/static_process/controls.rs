//! Bounded control construction over typed process tables, without saved commands.
use super::{FixedMmsModel, FixedModelError};
use crate::control::{ControlHandler, ControlPolicy};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Control construction input. Existing CO fields and matching CF.ctlModel are required.
#[derive(Clone, Copy, Debug)]
pub struct StaticControl<'a> {
    /// Logical-device MMS domain.
    pub domain: &'a [u8],
    /// Control base in LN$CO$object form, including any supported nested object path.
    pub item: &'a [u8],
    /// Explicit control behavior/resource policy; not an IEC conformance declaration.
    pub policy: ControlPolicy,
}
/// Explicit owned application actuation policy; installation never invokes it.
pub type StaticControlHandler = Box<dyn ControlHandler<Error = u16> + Send>;

impl FixedMmsModel {
    /// Atomically attach fresh idle controls after process construction, before clients.
    /// One handler per row, consumed on success or dropped without invocation on failure.
    /// No selection, pending command, diagnostic, termination, owner or application state
    /// is imported. Existing control state/handlers and process values survive rejection.
    /// Physical actuation remains the explicit handler's responsibility.
    /// # Errors
    /// Existing attach_control model/field checks, duplicates, handler-count mismatch,
    /// at most 128 total controls; input budget 1..8 MiB includes descriptors/identifiers.
    /// Domain/item at most 256 bytes, nonzero selection timeout, value limit 1..1 MiB
    /// and origin limit 0..64. These are the local static construction profile's bounds.
    pub fn apply_static_controls(
        &mut self,
        definitions: &[StaticControl<'_>],
        handlers: Vec<StaticControlHandler>,
        max_input_octets: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&max_input_octets)
            || definitions.len() > 128usize.saturating_sub(self.controls.len())
        {
            return Err(FixedModelError::ResourceLimit(
                "static control configuration",
            ));
        }
        if definitions.len() != handlers.len() {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        let mut total = core::mem::size_of_val(definitions);
        if total > max_input_octets {
            return Err(FixedModelError::ResourceLimit("static control bytes"));
        }
        for row in definitions {
            validate(row)?;
            for bytes in [row.domain, row.item] {
                total = total
                    .checked_add(bytes.len())
                    .filter(|value| *value <= max_input_octets)
                    .ok_or(FixedModelError::ResourceLimit("static control bytes"))?;
            }
        }
        let original = self.controls.len();
        for (row, handler) in definitions.iter().zip(handlers) {
            if let Err(error) = self.attach_control(row.domain, row.item, row.policy, handler) {
                self.controls.truncate(original);
                return Err(error);
            }
        }
        Ok(())
    }
}
pub(super) fn validate(row: &StaticControl<'_>) -> Result<(), FixedModelError> {
    super::validate(row.domain, 256)?;
    super::validate(row.item, 256)?;
    if row.policy.selection_timeout == 0
        || !(1..=1024 * 1024).contains(&row.policy.max_value_size)
        || row.policy.max_origin_size > 64
    {
        return Err(FixedModelError::InvalidComponentSchema);
    }
    Ok(())
}

mod c_source;
mod source;
#[cfg(test)]
mod source_tests;
#[cfg(test)]
mod tests;
