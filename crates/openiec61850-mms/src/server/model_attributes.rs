//! Protected retained-schema metadata; never infer types from one observed value.
use super::{CallerMmsModel, CallerMmsModelDirectoryPolicy};
use crate::{
    variable_access::{
        ObjectName, VariableAccessError,
        type_description::{self, BorrowedVariableAttributes, TypeLimits},
    },
    writer,
};
/// Exact name-based variable metadata request with a trusted association identity.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsVariableAttributesRequest<'a> {
    /// Original confirmed invocation.
    pub invoke_id: u32,
    /// Exact registered scoped variable name; no path/CDC inference is performed.
    pub name: ObjectName<'a>,
    /// Trusted application identity; authentication evidence belongs to the policy.
    pub association: u64,
}
/// Complete preflighted schema disclosure, before writing the response.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsVariableAttributesAccess<'a> {
    /// Original request with exact name and association identity.
    pub request: CallerMmsVariableAttributesRequest<'a>,
    /// Registered source row index.
    pub model_index: usize,
    /// Explicit retained type; caller model variables are not dynamically deletable.
    pub attributes: BorrowedVariableAttributes<'a>,
    /// Complete validated response size, including invoke ID envelope.
    pub encoded_size: usize,
}
/// Complete-PDU and type-tree quotas for caller-owned metadata.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsVariableAttributesLimits {
    /// Resolved type depth/node/name/full codec PDU limits.
    pub types: TypeLimits,
    /// Independent response cap, also bounded by actual output capacity.
    pub max_response_bytes: usize,
}
impl Default for CallerMmsVariableAttributesLimits {
    fn default() -> Self {
        Self {
            types: TypeLimits::default(),
            max_response_bytes: 65_536,
        }
    }
}
/// Local metadata failure; application wire-error mapping remains explicit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsVariableAttributesError {
    /// Invalid request/schema, quotas or response capacity.
    Codec(VariableAccessError),
    /// Exact registered name is absent.
    NotFound,
    /// Variable exists without an explicit retained schema; no type is synthesized.
    MissingSchema,
    /// Schema disclosure denied, independent of value/discovery/list access.
    AccessDenied,
}
impl core::fmt::Display for CallerMmsVariableAttributesError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::NotFound => f.write_str("metadata variable not found"),
            Self::MissingSchema => f.write_str("explicit variable schema is missing"),
            Self::AccessDenied => f.write_str("variable schema disclosure denied"),
        }
    }
}
impl core::error::Error for CallerMmsVariableAttributesError {}
impl From<VariableAccessError> for CallerMmsVariableAttributesError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
impl CallerMmsModel<'_, '_, '_, '_> {
    /// Publish the exact retained resolved schema after complete request/type/response preflight
    /// and explicit metadata permission. Both application-node and validated wire schemas use
    /// the existing codec; there is no allocation, temporary encoding or inferred type tree.
    /// Deletable is false because the caller model exposes no dynamic variable deletion; writable
    /// is a separate value flag. Output/model remain unchanged on every Result failure and success
    /// preserves the output tail. Callback effects are not rolled back. Missing schemas are local
    /// errors, never approximated from values. Bound the cap within negotiated transmit limits.
    /// # Errors
    /// Invalid request/schema/limits, missing name/schema, denied disclosure or insufficient capacity.
    pub fn encode_variable_attributes_authorized_into(
        &self,
        request: CallerMmsVariableAttributesRequest<'_>,
        limits: CallerMmsVariableAttributesLimits,
        policy: &mut impl CallerMmsModelDirectoryPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsVariableAttributesError> {
        writer::measured(|w| {
            type_description::encode_name_request(request.invoke_id, request.name, limits.types, w)
        })?;
        let model_index = (0..self.len())
            .find(|index| self.name_at(*index) == Some(request.name))
            .ok_or(CallerMmsVariableAttributesError::NotFound)?;
        let description = self
            .get(request.name)
            .ok_or(CallerMmsVariableAttributesError::NotFound)?
            .schema()
            .ok_or(CallerMmsVariableAttributesError::MissingSchema)?;
        let attributes = BorrowedVariableAttributes {
            deletable: false,
            description,
        };
        let prepared =
            type_description::PreparedAttributes::new(request.invoke_id, attributes, limits.types)?;
        let required = prepared.size();
        let budget = limits.max_response_bytes.min(output.len());
        if required > budget {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: "caller variable attributes response bytes",
                limit: budget,
            }
            .into());
        }
        if !policy.authorize_variable_attributes(CallerMmsVariableAttributesAccess {
            request,
            model_index,
            attributes,
            encoded_size: required,
        }) {
            return Err(CallerMmsVariableAttributesError::AccessDenied);
        }
        Ok(prepared.encode_into(output)?)
    }
}
