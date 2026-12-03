//! Explicit application policy over fully preflighted model operations.
use super::{CallerMmsModel, CallerMmsModelError, CallerMmsReadLimits, CallerMmsWriteBuffer};
use crate::{
    data::{BorrowedData, BorrowedDataValues, decode_data_borrowed_with_limits},
    variable_access::{
        BorrowedVariableSpecification, BorrowedVariables, ObjectName, VariableAccessLimits,
    },
};

/// Protected caller-model operation; authentication/association context belongs to the policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsAccessOperation {
    /// Read including projected selections.
    Read,
    /// Write including complete resulting parent snapshots.
    Write,
}
/// Aggregate request in original member order, after complete model/service preflight.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsAccessBatch<'a> {
    /// Protected operation.
    pub operation: CallerMmsAccessOperation,
    /// Exact scoped names and AlternateAccess selections.
    pub variables: BorrowedVariables<'a>,
    /// Original proposed values for Write, absent for Read.
    pub values: Option<BorrowedDataValues<'a>>,
}
/// One member's complete trusted model view and original requested selection.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsAccessRequest<'a> {
    /// Protected operation.
    pub operation: CallerMmsAccessOperation,
    /// Original member position.
    pub index: usize,
    /// Exact scoped name and selection; do not infer permission for other selections.
    pub variable: BorrowedVariableSpecification<'a>,
    /// Complete current parent value.
    pub current: BorrowedData<'a>,
    /// Original proposed value for Write, absent for Read.
    pub proposed: Option<BorrowedData<'a>>,
    /// Fully validated complete resulting parent for Write, absent for Read.
    pub candidate: Option<BorrowedData<'a>>,
}
/// Application policy evaluated once for the aggregate and then each member before publication.
/// Both decisions must permit. Defaults deny; no principal or trust is inferred from MMS names.
/// Bind authenticated association evidence in the implementation. Callback side effects are not
/// rolled back on denial/error; retained model/journal/output publication remains atomic.
pub trait CallerMmsAccessPolicy {
    /// Permit access through a retained named list, before aggregate/member decisions.
    /// Visibility alone does not grant permission. Defaults deny for protected named-list APIs.
    fn authorize_named_list(&mut self, _request: CallerMmsNamedListAccess<'_>) -> bool {
        false
    }
    /// Permit the complete aggregate operation; default denial includes empty batches.
    fn authorize_batch(&mut self, _request: CallerMmsAccessBatch<'_>) -> bool {
        false
    }
    /// Permit one member and its exact selection/current/resulting values.
    fn authorize_member(&mut self, _request: CallerMmsAccessRequest<'_>) -> bool {
        false
    }
}
/// Explicit safe default for a protected caller-model API.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerMmsDenyAll;
impl CallerMmsAccessPolicy for CallerMmsDenyAll {}

/// Retained list identity and visibility context for a protected Read or Write.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsNamedListAccess<'a> {
    /// Protected operation.
    pub operation: CallerMmsAccessOperation,
    /// Exact retained scoped list name.
    pub name: ObjectName<'a>,
    /// Caller-supplied association identity used for visibility, not authentication evidence.
    pub association: u64,
    /// Retained association-specific owner; absent for domain/VMD lists.
    pub owner: Option<u64>,
    /// Retained members, including exact names and selections in definition order.
    pub variables: BorrowedVariables<'a>,
}

impl CallerMmsModel<'_, '_, '_, '_> {
    /// Preflight a complete projected Read, authorize it and encode into caller output.
    /// Invalid requests/values/quotas and short output fail before policy callbacks.
    /// Aggregate/member denial preserves the whole output and model. Publication uses existing
    /// immutable model/codec invariants without further callbacks; policy effects are not rolled back.
    /// # Errors
    /// Full projected Read/capacity preflight or indexed aggregate/member access denial.
    /// # Panics
    /// Only if internal immutable validated model invariants are violated.
    pub fn encode_read_response_authorized_into(
        &self,
        id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        policy: &mut impl CallerMmsAccessPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        self.encode_read_response_authorized_fields(id, variables, limits, None, policy, output)
    }
    /// Preflight and authorize Read including the returned explicit member specification.
    /// Uses separate name/selection/result quotas for the complete response. Invalid selections,
    /// quotas or short output fail before any policy callback; denial preserves all output.
    /// # Errors
    /// Full model/response/capacity preflight or aggregate/member access denial.
    /// # Panics
    /// Only if immutable validated model invariants are violated.
    pub fn encode_read_response_with_specification_authorized_into(
        &self,
        id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        specification_limits: VariableAccessLimits,
        policy: &mut impl CallerMmsAccessPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        self.encode_read_response_authorized_fields(
            id,
            variables,
            limits,
            Some(specification_limits),
            policy,
            output,
        )
    }
    pub(crate) fn encode_read_response_authorized_fields(
        &self,
        id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        specification_limits: Option<VariableAccessLimits>,
        policy: &mut impl CallerMmsAccessPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        let required =
            self.measure_read_response_fields(id, variables, limits, specification_limits)?;
        if output.len() < required {
            return Err(openiec61850_ber::SliceEncodeError::BufferTooSmall { required }.into());
        }
        Self::authorize_batch(CallerMmsAccessOperation::Read, variables, None, policy)?;
        for (index, variable) in variables.iter().enumerate() {
            let current = self
                .get(variable.name)
                .expect("preflighted read target")
                .value()
                .map_err(|error| CallerMmsModelError::Value { index, error })?;
            if !policy.authorize_member(CallerMmsAccessRequest {
                operation: CallerMmsAccessOperation::Read,
                index,
                variable,
                current,
                proposed: None,
                candidate: None,
            }) {
                return Err(CallerMmsModelError::AccessDenied { index: Some(index) });
            }
        }
        self.encode_read_response_fields(id, variables, limits, specification_limits, output)
    }
    pub(super) fn authorize_batch(
        operation: CallerMmsAccessOperation,
        variables: BorrowedVariables<'_>,
        values: Option<BorrowedDataValues<'_>>,
        policy: &mut impl CallerMmsAccessPolicy,
    ) -> Result<(), CallerMmsModelError> {
        if policy.authorize_batch(CallerMmsAccessBatch {
            operation,
            variables,
            values,
        }) {
            Ok(())
        } else {
            Err(CallerMmsModelError::AccessDenied { index: None })
        }
    }
    pub(super) fn authorize_staged(
        &self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        scratch: &[CallerMmsWriteBuffer<'_>],
        policy: &mut impl CallerMmsAccessPolicy,
    ) -> Result<(), CallerMmsModelError> {
        Self::authorize_batch(
            CallerMmsAccessOperation::Write,
            variables,
            Some(values),
            policy,
        )?;
        for (index, ((variable, proposed), buffer)) in variables
            .iter()
            .zip(values.iter())
            .zip(scratch.iter())
            .enumerate()
        {
            let retained = self.get(variable.name).expect("preflighted write target");
            let current = retained
                .value()
                .map_err(|error| CallerMmsModelError::Value { index, error })?;
            let candidate = decode_data_borrowed_with_limits(
                buffer.prepared().expect("fully staged write"),
                retained.data_limits(),
            )
            .map_err(|error| CallerMmsModelError::Value {
                index,
                error: error.into(),
            })?;
            if !policy.authorize_member(CallerMmsAccessRequest {
                operation: CallerMmsAccessOperation::Write,
                index,
                variable,
                current,
                proposed: Some(proposed),
                candidate: Some(candidate),
            }) {
                return Err(CallerMmsModelError::AccessDenied { index: Some(index) });
            }
        }
        Ok(())
    }
}
