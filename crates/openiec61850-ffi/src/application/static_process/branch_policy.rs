//! Scalar opt-in policy; no projected report semantics are inferred.
use crate::application::{OpenIec61850Model, boundary, handle};
use crate::{OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT};
use openiec61850_server::fixed_model::BranchAccessPolicy;
pub(in crate::application) fn policy(value: u8) -> Result<BranchAccessPolicy, i32> {
    match value {
        0 => Ok(BranchAccessPolicy::Disabled),
        1 => Ok(BranchAccessPolicy::OrderedStructure),
        _ => Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    }
}

/// Initial branch execution policy: 0 disabled, 1 experimental ordered Structure Read/Write.
/// Install before serving/reports/logs; replacement is rejected. No callbacks/events/I/O.
/// This does not enable report rebinding or claim normative/independent interoperability.
/// # Safety
/// Exclusive live model; no concurrent/reentrant calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_branch_access_policy(
    model: *mut OpenIec61850Model,
    value: u8,
) -> i32 {
    boundary(|| {
        let policy = policy(value)?;
        let model = unsafe { handle(model)? };
        model
            .model
            .apply_static_branch_access_policy(policy)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OPENIEC61850_STATUS_OK;
    use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelLimits};
    #[test]
    fn invalid_and_duplicate_policy_preserve_explicit_opt_in() {
        let mut owned = Box::new(OpenIec61850Model {
            origin: None,
            model: FixedMmsModel::new_variables(
                b"v",
                b"m",
                b"r",
                vec![],
                FixedModelLimits::default(),
            )
            .unwrap(),
            result: Vec::new(),
        });
        let model = &raw mut *owned;
        assert_eq!(
            unsafe {
                openiec61850_model_apply_static_branch_access_policy(std::ptr::null_mut(), 0)
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { openiec61850_model_apply_static_branch_access_policy(model, 2) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { openiec61850_model_apply_static_branch_access_policy(model, 1) },
            OPENIEC61850_STATUS_OK
        );
        assert_eq!(
            unsafe { openiec61850_model_apply_static_branch_access_policy(model, 0) },
            OPENIEC61850_STATUS_MALFORMED_INPUT
        );
        assert_eq!(
            owned.model.branch_access_policy(),
            BranchAccessPolicy::OrderedStructure
        );
    }
}
