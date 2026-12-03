//! Explicit setting-value read class and externally observed selected-value schema.
use super::{BorrowedData, FunctionalConstraint};
use crate::{
    data::DataLimits,
    variable_access::type_description::{BorrowedType, TypeLimits},
};

/// Only committed SG or private edit SE reads are admitted by the edit session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerSettingValueClass {
    /// Committed SG values; this does not select a particular inactive group.
    Committed,
    /// Private SE values, subject to peer ownership and reservation checks.
    Editing,
}
impl CallerSettingValueClass {
    pub(crate) const fn constraint(self) -> FunctionalConstraint {
        match self {
            Self::Committed => FunctionalConstraint::SETTING_GROUP,
            Self::Editing => FunctionalConstraint::SETTING_EDIT,
        }
    }
}

/// Explicit observed type for the exact value selected by a Read/Write.
/// The application must preserve original-peer/reference/selection provenance and
/// supply a schema for the selected value, not blindly reuse an unselected root type.
/// This wrapper neither fetches metadata nor asserts CDC/edition conformance.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingValueSchema<'a> {
    /// Complete borrowed type, independent of the client receive storage during use.
    pub description: BorrowedType<'a>,
    /// Explicit entire-type tree/encoding quotas.
    pub types: TypeLimits,
    /// Explicit entire-value tree/encoding quotas.
    pub data: DataLimits,
}
impl CallerSettingValueSchema<'_> {
    /// Check the entire selected type/value without allocation or writes.
    /// Invalid trees, quota excess and type/size/precision mismatch return false.
    pub fn accepts(self, value: BorrowedData<'_>) -> bool {
        self.description
            .check_value(value, self.types, self.data)
            .unwrap_or(false)
    }
}
