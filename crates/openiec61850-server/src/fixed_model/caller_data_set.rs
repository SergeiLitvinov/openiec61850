//! Owned offline definitions, installed through the original caller registry and type engine.
use super::FixedMmsModel;
use crate::data_set::DataSetScope;
use alloc::{string::String, vec, vec::Vec};
use openiec61850_mms::{
    server::{
        CallerMmsModel, CallerMmsReadLimits, CallerNamedListBindingError, CallerNamedListIdentity,
        CallerNamedListRegistry,
    },
    variable_access::{
        BorrowedNamedVariableList, BorrowedVariables, ObjectName, VariableAccessError,
        VariableAccessLimits, VariableSpecification,
        decode_define_named_variable_list_request_borrowed,
        encode_define_named_variable_list_request_into, measure_define_named_variable_list_request,
        type_description::{TypeLimits, decode_type_borrowed, encode_type},
    },
};

/// Explicit offline export bounds; runtime registration also applies the caller's own quotas.
#[derive(Clone, Copy, Debug)]
pub struct CallerDataSetPlanLimits {
    /// Definition member/name/selection quotas.
    pub definition: VariableAccessLimits,
    /// Each complete declaration-derived base-variable type tree.
    pub types: TypeLimits,
    /// Maximum definition plus all encoded per-member base schemas; not a heap-size estimate.
    /// Zero refuses export.
    pub maximum_encoded_bytes: usize,
}
impl Default for CallerDataSetPlanLimits {
    fn default() -> Self {
        Self {
            definition: VariableAccessLimits::default(),
            types: TypeLimits::default(),
            maximum_encoded_bytes: 1_048_576,
        }
    }
}

/// A complete immutable static definition and declaration-derived base schemas.
/// Construction may allocate; inspection and installation use original borrowed codecs/owners.
/// Current process values are not exported and need not equal SCL initial values.
#[derive(Clone, Debug)]
pub struct CallerDataSetPlan {
    reference: String,
    definition: Vec<u8>,
    schemas: Vec<Vec<u8>>,
    limits: CallerDataSetPlanLimits,
}
/// Offline resolution or atomic runtime installation failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerDataSetPlanError {
    /// No exact static definition; dynamic/association shadowing is never used.
    UnknownDataSet,
    /// Invalid explicit quotas, member bound, aggregate size or checked size overflow.
    Limits,
    /// Exact mapped domain/item reference is invalid.
    Reference,
    /// Missing declaration-derived source schema at this ordered member index.
    SourceSchema {
        /// Original member position.
        index: usize,
    },
    /// Missing caller row, absent schema or a different complete base-variable schema.
    TargetSchema {
        /// Original member position.
        index: usize,
    },
    /// Shared definition/type codec rejected a value or its quota.
    Codec(VariableAccessError),
    /// Original caller registration/version/projection preflight refused.
    Binding(CallerNamedListBindingError),
}
impl core::fmt::Display for CallerDataSetPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDataSet => f.write_str("unknown static dataset"),
            Self::Limits => f.write_str("caller dataset export quota exceeded or invalid"),
            Self::Reference => f.write_str("invalid mapped dataset/member reference"),
            Self::SourceSchema { index } => {
                write!(f, "dataset member {index} has no source schema")
            }
            Self::TargetSchema { index } => write!(
                f,
                "dataset member {index} has a different or missing caller schema"
            ),
            Self::Codec(error) => error.fmt(f),
            Self::Binding(error) => error.fmt(f),
        }
    }
}
impl core::error::Error for CallerDataSetPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Binding(e) => Some(e),
            _ => None,
        }
    }
}
impl From<VariableAccessError> for CallerDataSetPlanError {
    fn from(error: VariableAccessError) -> Self {
        Self::Codec(error)
    }
}
fn name(reference: &str) -> Result<ObjectName<'_>, CallerDataSetPlanError> {
    let (domain, item) = reference
        .split_once('/')
        .ok_or(CallerDataSetPlanError::Reference)?;
    if domain.is_empty() || item.is_empty() || item.contains('/') {
        return Err(CallerDataSetPlanError::Reference);
    }
    Ok(ObjectName::DomainSpecific {
        domain_id: domain.as_bytes(),
        item_id: item.as_bytes(),
    })
}
impl FixedMmsModel {
    /// Export one exact static dataset, preserving order and every original AlternateAccess.
    /// Full base schemas (including virtual FC/DO structures) come from declaration metadata,
    /// never from a current value. Unknown/untyped members or exceeded quotas fail closed.
    /// This generic export records the current model's engineering; only the SCL constructor
    /// establishes correspondence to one parsed input. No values, rights or control state copied.
    /// # Errors
    /// Unknown static definition, invalid reference, missing source schema or explicit quotas.
    pub fn caller_data_set_plan(
        &self,
        reference: &str,
        limits: CallerDataSetPlanLimits,
    ) -> Result<CallerDataSetPlan, CallerDataSetPlanError> {
        let set = self
            .data_sets
            .definitions()
            .find(|set| set.scope == DataSetScope::Static && set.reference == reference)
            .ok_or(CallerDataSetPlanError::UnknownDataSet)?;
        if limits.maximum_encoded_bytes == 0 || set.members.len() > limits.definition.max_items {
            return Err(CallerDataSetPlanError::Limits);
        }
        let variables = set
            .members_with_access()
            .map(|(reference, alternate_access)| {
                Ok(VariableSpecification {
                    name: name(reference)?,
                    alternate_access,
                })
            })
            .collect::<Result<Vec<_>, CallerDataSetPlanError>>()?;
        let borrowed = BorrowedNamedVariableList {
            name: name(reference)?,
            variables: BorrowedVariables::from_owned(&variables),
        };
        let used = measure_define_named_variable_list_request(0, borrowed, limits.definition)?;
        if used > limits.maximum_encoded_bytes {
            return Err(CallerDataSetPlanError::Limits);
        }
        let mut definition = vec![0; used];
        encode_define_named_variable_list_request_into(
            0,
            borrowed,
            limits.definition,
            &mut definition,
        )?;
        let mut total = used;
        let mut schemas = Vec::new();
        for (index, variable) in variables.iter().enumerate() {
            let schema = self
                .position(variable.name)
                .and_then(|i| self.variable_types[i].clone())
                .or_else(|| self.aggregate_type(variable.name))
                .ok_or(CallerDataSetPlanError::SourceSchema { index })?;
            let mut encoded = Vec::new();
            encode_type(&schema, limits.types, &mut encoded)?;
            total = total
                .checked_add(encoded.len())
                .filter(|n| *n <= limits.maximum_encoded_bytes)
                .ok_or(CallerDataSetPlanError::Limits)?;
            schemas.push(encoded);
        }
        Ok(CallerDataSetPlan {
            reference: String::from(reference),
            definition,
            schemas,
            limits,
        })
    }
}
impl CallerDataSetPlan {
    /// Complete original DefineNamedVariableList encoding with invoke ID zero.
    /// Immutable offline construction bytes, not an outgoing request or authorization decision.
    pub fn encoded_definition(&self) -> &[u8] {
        &self.definition
    }
    /// Whether an address range intersects this plan or any of its complete owned allocations.
    /// For foreign-function boundary validation only: the pointer is never dereferenced.
    /// Includes unused allocation capacity and metadata; checked address overflow overlaps.
    /// Empty ranges do not overlap. No allocation or process/model access occurs.
    pub fn overlaps_storage(&self, address: *const u8, length: usize) -> bool {
        let overlaps = |base: *const u8, size: usize| {
            if length == 0 || size == 0 {
                return false;
            }
            match (
                address.addr().checked_add(length),
                base.addr().checked_add(size),
            ) {
                (Some(end), Some(other_end)) => address.addr() < other_end && base.addr() < end,
                _ => true,
            }
        };
        overlaps(
            core::ptr::from_ref(self).cast(),
            core::mem::size_of::<Self>(),
        ) || overlaps(self.reference.as_ptr(), self.reference.capacity())
            || overlaps(self.definition.as_ptr(), self.definition.capacity())
            || overlaps(
                self.schemas.as_ptr().cast(),
                self.schemas
                    .capacity()
                    .saturating_mul(core::mem::size_of::<Vec<u8>>()),
            )
            || self
                .schemas
                .iter()
                .any(|schema| overlaps(schema.as_ptr(), schema.capacity()))
    }
    /// Exact MMS-mapped static dataset reference; no human-reference conversion.
    pub fn reference(&self) -> &str {
        &self.reference
    }
    /// Ordered complete base schemas. Repeated base members retain repeated schema entries.
    /// Decode each with `type_limits`; pair its index with the original definition's members.
    pub fn schemas(&self) -> &[Vec<u8>] {
        &self.schemas
    }
    /// Type quotas used when every immutable source schema was encoded and checked.
    pub const fn type_limits(&self) -> TypeLimits {
        self.limits.types
    }
    /// Original definition/AlternateAccess budgets retained by the immutable plan.
    pub const fn definition_limits(&self) -> VariableAccessLimits {
        self.limits.definition
    }
    /// Inspect original scoped name/member selections without allocating.
    /// # Errors
    /// Shared codec invariant failure; the immutable constructor validates the whole definition.
    pub fn definition(&self) -> Result<BorrowedNamedVariableList<'_>, CallerDataSetPlanError> {
        Ok(decode_define_named_variable_list_request_borrowed(
            &self.definition,
            self.limits.definition,
        )?
        .1)
    }
    /// Install one non-deletable, globally visible static list and capture its new identity.
    /// Requires an explicitly enabled unique caller namespace and exact base names/type schemas
    /// in the actual target model. Whole source schemas must agree, including widths, component
    /// names/order and array counts; matching current values alone is insufficient. Original
    /// projected-read limits check every selection before the single original registry commit.
    /// No allocation, driver I/O, model mutation, control rebind or automatic ConfRev change.
    /// Caller must quiesce engineering and apply access policy before this local operation.
    /// # Errors
    /// Missing/different target schema, namespace or original projection/registry/storage refusal.
    /// Failure preserves registry generations/definitions and the complete target model.
    pub fn install(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        registry: &mut CallerNamedListRegistry<'_, '_>,
        limits: CallerMmsReadLimits,
    ) -> Result<CallerNamedListIdentity, CallerDataSetPlanError> {
        let definition = self.definition_for_model(model)?;
        registry
            .define_projected_bound_identity(model, definition, None, false, limits)
            .map_err(CallerDataSetPlanError::Binding)
    }
    /// Borrow this source definition after comparing every full base schema with the actual model.
    /// Use it in a prepared multi-definition transaction before coordinating original LCBs.
    /// Shared projection/registry preflight remains required; this method changes no owner.
    /// # Errors
    /// Missing/different complete caller schemas or immutable source codec invariant failure.
    pub fn definition_for_model(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<BorrowedNamedVariableList<'_>, CallerDataSetPlanError> {
        let definition = self.definition()?;
        for (index, (member, schema)) in definition.variables.iter().zip(&self.schemas).enumerate()
        {
            let expected = decode_type_borrowed(schema, self.limits.types)?;
            if model
                .get(member.name)
                .and_then(openiec61850_mms::server::CallerMmsValue::schema)
                != Some(expected)
            {
                return Err(CallerDataSetPlanError::TargetSchema { index });
            }
        }
        Ok(definition)
    }
}
