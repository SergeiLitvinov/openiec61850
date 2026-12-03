//! Preserve explicit experimental execution policy during static construction.
use super::{FixedMmsModel, FixedModelError};
use crate::fixed_model::BranchAccessPolicy;
#[cfg(test)]
use alloc::vec;
impl FixedMmsModel {
    /// Current explicit multi-branch execution policy. Disabled by default.
    #[must_use]
    pub const fn branch_access_policy(&self) -> BranchAccessPolicy {
        self.branch_access
    }

    /// Install initial policy before serving and before reports/logs. This preserves the
    /// existing experimental ordered-Structure Read/Write contract; report rebinding and
    /// normative/independent interoperability acceptance remain outside this policy.
    /// No callbacks, events, I/O or allocations. Rejection preserves prior behavior.
    /// # Errors
    /// An enabled policy already exists, or reports/logs were installed first.
    pub fn apply_static_branch_access_policy(
        &mut self,
        policy: BranchAccessPolicy,
    ) -> Result<(), FixedModelError> {
        if self.branch_access != BranchAccessPolicy::Disabled {
            return Err(FixedModelError::DuplicateVariable);
        }
        if !self.reports.is_empty() || !self.logs.is_empty() {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        self.branch_access = policy;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixed_model::FixedModelLimits;
    #[test]
    fn explicit_policy_rejects_replacement_without_changing_behavior() {
        let mut model =
            FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
                .unwrap();
        model
            .apply_static_branch_access_policy(BranchAccessPolicy::Disabled)
            .unwrap();
        model
            .apply_static_branch_access_policy(BranchAccessPolicy::OrderedStructure)
            .unwrap();
        for policy in [
            BranchAccessPolicy::Disabled,
            BranchAccessPolicy::OrderedStructure,
        ] {
            assert!(model.apply_static_branch_access_policy(policy).is_err());
            assert_eq!(
                model.branch_access_policy(),
                BranchAccessPolicy::OrderedStructure
            );
        }
    }
}
