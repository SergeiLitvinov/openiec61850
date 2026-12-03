//! Offline original-model engineering; target verification uses the shared no-heap plan.
use super::FixedMmsModel;
use alloc::{string::String, vec::Vec};
use openiec61850_mms::{
    server::{
        CallerMmsModel,
        control::ControlModel,
        control_service::{
            ControlBinding, ControlBindingPlan, ControlBindingPlanAttribute,
            ControlBindingPlanError, ControlBindingPlanLimits, ControlBindingRole,
        },
    },
    variable_access::{ObjectName, VariableAccessError},
};
mod export;
mod source;
/// Offline snapshot/export bounds; target attachment retains its own independent limits.
#[derive(Clone, Copy, Debug)]
pub struct CallerControlPlanLimits {
    /// Common borrowed declaration/endpoint profile.
    pub binding: ControlBindingPlanLimits,
    /// Maximum original rows inspected in the offline snapshot.
    pub maximum_source_variables: usize,
    /// Aggregate source value/name/type plus exported declaration bytes, not a heap estimate.
    pub maximum_source_bytes: usize,
}
impl Default for CallerControlPlanLimits {
    fn default() -> Self {
        Self {
            binding: ControlBindingPlanLimits::default(),
            maximum_source_variables: 4096,
            maximum_source_bytes: 8 * 1024 * 1024,
        }
    }
}
/// Offline engineering failure; no live control or model is modified.
#[derive(Debug)]
pub enum CallerControlPlanError {
    /// Reference/variable/type quota or checked size overflow.
    Limits,
    /// Missing or untyped original process row at this source index.
    Source {
        /// Original declaration position.
        index: usize,
    },
    /// Source or target shared type/name codec refused.
    Codec(VariableAccessError),
    /// Shared control declaration or original endpoint refused.
    Binding(ControlBindingPlanError),
}
impl core::fmt::Display for CallerControlPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Limits => f.write_str("caller control source/export quota exceeded"),
            Self::Source { index } => write!(f, "invalid source control declaration {index}"),
            Self::Codec(e) => e.fmt(f),
            Self::Binding(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerControlPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Binding(e) => Some(e),
            _ => None,
        }
    }
}
impl From<VariableAccessError> for CallerControlPlanError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
impl From<ControlBindingPlanError> for CallerControlPlanError {
    fn from(e: ControlBindingPlanError) -> Self {
        Self::Binding(e)
    }
}
#[derive(Debug)]
struct Attribute {
    role: ControlBindingRole,
    domain: Vec<u8>,
    item: Vec<u8>,
    schema: Vec<u8>,
}
/// Immutable owned offline declarations. No values, permissions or command/session state copied.
#[derive(Debug)]
pub struct CallerControlPlan {
    reference: String,
    mode: ControlModel,
    attributes: Vec<Attribute>,
    limits: ControlBindingPlanLimits,
}
impl CallerControlPlan {
    /// Original canonical domain/Oper reference selected at source construction.
    pub fn reference(&self) -> &str {
        &self.reference
    }
    /// Original source CF.ctlModel, independently checked against the eventual target.
    pub const fn mode(&self) -> ControlModel {
        self.mode
    }
    /// Common plan/endpoint limits used for source and target checks.
    pub const fn limits(&self) -> ControlBindingPlanLimits {
        self.limits
    }
    /// Original names/encoded schemas, usable by a custom static artifact generator.
    pub fn attributes(&self) -> impl ExactSizeIterator<Item = ControlBindingPlanAttribute<'_>> {
        self.attributes
            .iter()
            .map(|row| ControlBindingPlanAttribute {
                role: row.role,
                name: ObjectName::DomainSpecific {
                    domain_id: &row.domain,
                    item_id: &row.item,
                },
                encoded_type: &row.schema,
            })
    }
    /// Verify the actual target through the same borrowed plan used on no-heap devices.
    /// Does not allocate, copy values, install authority or reset/rebind a running control.
    /// Returned names borrow target rows and references borrow caller bytes, not this plan.
    /// Keep original engineering quiescent and construct a fresh idle endpoint afterwards.
    /// # Errors
    /// Target full schemas/configuration/rights, exact topology or reference storage refused.
    pub fn bind<'out, 'name: 'out>(
        &self,
        model: &CallerMmsModel<'_, 'name, '_, '_>,
        references: &'out mut [u8],
    ) -> Result<ControlBinding<'out>, CallerControlPlanError> {
        let mut rows = [ControlBindingPlanAttribute {
            role: ControlBindingRole::Operate,
            name: ObjectName::VmdSpecific(b"unused"),
            encoded_type: &[],
        }; 4];
        for (target, source) in rows.iter_mut().zip(self.attributes()) {
            *target = source;
        }
        Ok(
            ControlBindingPlan::attach(&rows[..self.attributes.len()], self.mode, self.limits)?
                .bind(model, references)?,
        )
    }
}
#[cfg(test)]
mod tests;
