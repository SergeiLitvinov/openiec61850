//! Trusted process-value transactions and explicit application policies.
use super::{
    AccessResult, AssociationId, Data, DataSetError, FixedMmsModel, FixedModelError, FixedVariable,
    ObjectName, VariableSpecification, WriteResult, decode_data, encode_data,
    object_name_from_reference, type_attributes, validate, validate_component_schema,
};
use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::type_description::{
    TypeDescription, TypeLimits, encode_type,
};
impl FixedMmsModel {
    pub(crate) fn into_variables(self) -> Vec<FixedVariable> {
        self.variables
    }

    pub(crate) fn declarations(
        &self,
    ) -> impl Iterator<Item = (&FixedVariable, Option<&TypeDescription>)> {
        self.variables
            .iter()
            .zip(self.variable_types.iter().map(Option::as_ref))
    }
    pub(super) fn effective_value(&self, index: usize) -> &[u8] {
        self.substitutions[index]
            .as_deref()
            .unwrap_or(&self.variables[index].encoded_value)
    }
    /// Replace Identify strings atomically; existing associations observe the next query.
    /// # Errors
    /// Empty/non-visible strings or the configured identity length limit.
    pub fn set_identity(
        &mut self,
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
    ) -> Result<(), FixedModelError> {
        for value in [vendor, model, revision] {
            validate(value, self.max_identity_length)?;
        }
        self.vendor = vendor.to_vec();
        self.model = model.to_vec();
        self.revision = revision.to_vec();
        Ok(())
    }
    /// Add a fully declared variable without renumbering existing objects or retained bindings.
    /// Removal and changing existing schemas are separate engineering operations.
    /// # Errors
    /// Duplicate/invalid name, value/schema mismatch or configured variable/type bounds.
    pub fn add_variable(
        &mut self,
        variable: FixedVariable,
        description: TypeDescription,
    ) -> Result<(), FixedModelError> {
        if self.variables.len() >= self.max_variables {
            return Err(FixedModelError::ResourceLimit("variable"));
        }
        validate(&variable.domain, self.max_type_identifier_length)?;
        validate(&variable.item, self.max_type_identifier_length)?;
        let name = ObjectName::DomainSpecific {
            domain_id: &variable.domain,
            item_id: &variable.item,
        };
        if self.position(name).is_some() || self.has_report_name(name) {
            return Err(FixedModelError::DuplicateVariable);
        }
        let schema = self.declaration_schema(&variable, &description)?;
        if self.aggregate_append_bound(&variable) {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        self.variables.push(variable);
        self.variable_types.push(Some(description));
        self.component_schemas.push(schema);
        self.substitutions.push(None);
        self.deadbands.push(None);
        self.trigger_policies.push(None);
        self.enum_rules.push(None);
        self.remote_writable.push(true);
        Ok(())
    }
    pub(super) fn declaration_schema(
        &self,
        variable: &FixedVariable,
        description: &TypeDescription,
    ) -> Result<Vec<super::ComponentSchema>, FixedModelError> {
        validate(&variable.domain, self.max_type_identifier_length)?;
        validate(&variable.item, self.max_type_identifier_length)?;
        let limits = TypeLimits {
            max_identifier_length: self
                .max_type_identifier_length
                .min(TypeLimits::default().max_identifier_length),
            ..TypeLimits::default()
        };
        encode_type(description, limits, &mut Vec::new())
            .map_err(FixedModelError::VariableAccess)?;
        let value = decode_data(&variable.encoded_value).map_err(FixedModelError::Data)?;
        let schema = type_attributes::schema(description);
        if !description.accepts_value(&value)
            || !validate_component_schema(&value, &schema, limits.max_identifier_length)?
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        Ok(schema)
    }
    /// Atomically append several complete declarations, preserving the prior model on failure.
    /// # Errors
    /// The same validation and limits as add_variable.
    pub fn add_variables(
        &mut self,
        variables: Vec<(FixedVariable, TypeDescription)>,
    ) -> Result<(), FixedModelError> {
        let original = self.variables.len();
        for (variable, kind) in variables {
            if let Err(error) = self.add_variable(variable, kind) {
                self.variables.truncate(original);
                self.variable_types.truncate(original);
                self.component_schemas.truncate(original);
                self.substitutions.truncate(original);
                self.deadbands.truncate(original);
                self.trigger_policies.truncate(original);
                self.enum_rules.truncate(original);
                self.remote_writable.truncate(original);
                return Err(error);
            }
        }
        Ok(())
    }
    /// Append a batch of generated declarations, retaining their Enum restrictions.
    /// # Errors
    /// As for `add_variables`, or a value outside its declared Enum catalog.
    pub fn add_static_variables(
        &mut self,
        variables: Vec<(FixedVariable, super::StaticVariableType)>,
    ) -> Result<(), FixedModelError> {
        let start = self.variables.len();
        let mut declarations = Vec::with_capacity(variables.len());
        let mut rules = Vec::with_capacity(variables.len());
        for (variable, metadata) in variables {
            if let Some(rule) = &metadata.rule {
                let value =
                    super::decode_data(&variable.encoded_value).map_err(FixedModelError::Data)?;
                if !rule.accepts(&value) {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
            declarations.push((variable, metadata.kind));
            rules.push(metadata.rule);
        }
        self.add_variables(declarations)?;
        for (slot, rule) in self.enum_rules[start..].iter_mut().zip(rules) {
            *slot = rule;
        }
        Ok(())
    }

    /// Mark a variable read-only to remote writes; trusted process updates remain possible.
    /// # Errors
    /// Unknown variable.
    pub fn set_remote_writable(
        &mut self,
        name: ObjectName<'_>,
        writable: bool,
    ) -> Result<(), FixedModelError> {
        let index = self
            .position(name)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        self.remote_writable[index] = writable;
        Ok(())
    }
    /// Latest explicit UTC timestamp and quality supplied by the application.
    pub fn utc_time(&self) -> [u8; 8] {
        self.utc_time
    }
    /// Encode a static data-set snapshot as consecutive MMS Data values, bounded in aggregate.
    /// # Errors
    /// Missing set/member, unsupported value or aggregate byte limit.
    pub fn encode_data_set(
        &self,
        reference: &str,
        maximum: usize,
    ) -> Result<(usize, Vec<u8>), FixedModelError> {
        let set = self
            .data_sets
            .resolve(AssociationId(0), reference)
            .ok_or_else(|| {
                FixedModelError::DataSet(DataSetError::NotFound(reference.to_owned()))
            })?;
        let mut output = Vec::new();
        for (member, alternate_access) in set.members_with_access() {
            let name = object_name_from_reference(member)?;
            let AccessResult::Success(value) = self.read_local(&VariableSpecification {
                name,
                alternate_access,
            }) else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            let mut encoded = Vec::new();
            encode_data(&value, &mut encoded).map_err(FixedModelError::Data)?;
            if encoded.len() > maximum.saturating_sub(output.len()) {
                return Err(FixedModelError::ResourceLimit("data-set snapshot"));
            }
            output.extend_from_slice(&encoded);
        }
        Ok((set.members.len(), output))
    }
    /// Set an absolute reporting deadband for a scalar numeric variable. GI/integrity always use
    /// the latest effective value. Direct and aggregate members keep independent scalar
    /// comparison baselines; sibling changes do not reset a below-threshold leaf.
    /// # Errors
    /// Missing/non-numeric variable, non-finite or negative threshold.
    pub fn set_deadband(
        &mut self,
        name: ObjectName<'_>,
        threshold: Option<f64>,
    ) -> Result<(), FixedModelError> {
        let index = self
            .position(name)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if threshold.is_some_and(|v| !v.is_finite() || v < 0.0)
            || (threshold.is_some() && numeric(self.effective_value(index)).is_none())
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        self.deadbands[index] = threshold;
        Ok(())
    }
    /// Select or clear a trusted application substitution. Physical updates continue to be stored;
    /// clearing substitution reveals their latest value. Quality is explicit application data and
    /// can be committed together with other attributes through update_batch.
    /// Attached control and setting-group fields cannot receive a substitution.
    /// # Errors
    /// Missing object, value/schema mismatch, encoding or report/log admission failure.
    pub fn set_substitution(
        &mut self,
        name: ObjectName<'_>,
        value: Option<&Data<'_>>,
    ) -> Result<(), FixedModelError> {
        let index = self
            .position(name)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        let encoded = if let Some(value) = value {
            if self.control_or_setting_owns(index)
                || self.logs.iter().any(|log| log.fields.contains(&index))
            {
                return Err(FixedModelError::AccessDenied);
            }
            if self.variable_types[index]
                .as_ref()
                .is_none_or(|kind| !kind.accepts_value(value))
                || self.enum_rules[index]
                    .as_ref()
                    .is_some_and(|rule| !rule.accepts(value))
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            let mut bytes = Vec::new();
            encode_data(value, &mut bytes).map_err(FixedModelError::Data)?;
            Some(bytes)
        } else {
            None
        };
        let previous = core::mem::replace(&mut self.substitutions[index], encoded);
        if let Err(error) = self.record_process_events(&[]) {
            self.substitutions[index] = previous;
            return Err(error);
        }
        Ok(())
    }
    /// Commit a batch of trusted process values atomically, including value/quality/time triples.
    /// Entries are applied in order; multiple selections of one variable share one transaction.
    /// This does not invoke command or setting activation callbacks.
    /// # Errors
    /// Missing objects, forbidden control/configuration FCs, type/selection mismatch, report/log
    /// admission or missing UTC for a triggered enabled log.
    /// All values, reports, journal records and LCB metadata are preserved on failure.
    pub fn update_batch(
        &mut self,
        changes: &[(VariableSpecification<'_>, Data<'_>)],
    ) -> Result<(), FixedModelError> {
        if changes.is_empty() {
            return Ok(());
        }
        if changes.len() > self.max_variables {
            return Err(FixedModelError::ResourceLimit("update batch"));
        }
        let mut affected = BTreeSet::new();
        let mut event_names = Vec::new();
        let mut expanded_count = 0;
        let has_event_services = !self.reports.is_empty() || !self.logs.is_empty();
        for (spec, _) in changes {
            let ObjectName::DomainSpecific { item_id, .. } = spec.name else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            if !matches!(item_id.split(|b| *b == b'$').nth(1), Some(b"ST" | b"MX")) {
                return Err(FixedModelError::AccessDenied);
            }
            let targets = if let Some(index) = self.position(spec.name) {
                alloc::vec![super::aggregate::write::Target {
                    index,
                    access: spec.alternate_access.clone()
                }]
            } else {
                self.aggregate_write_targets(spec)
                    .flatten()
                    .ok_or(FixedModelError::InvalidIdentifier)?
            };
            if targets.len() > self.max_variables - expanded_count {
                return Err(FixedModelError::ResourceLimit("expanded update batch"));
            }
            expanded_count += targets.len();
            for target in targets {
                let index = target.index;
                affected.insert(index);
                if has_event_services {
                    let variable = &self.variables[index];
                    event_names.push((
                        variable.domain.clone(),
                        variable.item.clone(),
                        target.access,
                    ));
                }
            }
        }
        let previous: Vec<_> = affected
            .into_iter()
            .map(|index| (index, self.variables[index].encoded_value.clone()))
            .collect();
        let event_specs: Vec<_> = event_names
            .iter()
            .map(|(domain, item, access)| VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                alternate_access: access.clone(),
            })
            .collect();
        let result = (|| {
            for (spec, value) in changes {
                let result = if let Some(result) = self.write_aggregate_values(spec, value) {
                    result?
                } else {
                    self.write_specification(spec, value)?
                };
                if result != WriteResult::Success {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
            self.record_process_events(&event_specs)
        })();
        if result.is_err() {
            for (index, value) in previous {
                self.variables[index].encoded_value = value;
            }
        }
        result
    }
}
pub(super) enum Numeric {
    Integer(i128),
    Float(f64),
}

pub(super) fn numeric(bytes: &[u8]) -> Option<Numeric> {
    match decode_data(bytes).ok()? {
        Data::Integer(value) => return Some(Numeric::Integer(i128::from(value))),
        Data::Unsigned(value) => return Some(Numeric::Integer(i128::from(value))),
        Data::FloatingPoint([8, mantissa @ ..]) if mantissa.len() == 4 => {
            Some(f64::from(f32::from_be_bytes(mantissa.try_into().ok()?)))
        }
        Data::FloatingPoint([11, mantissa @ ..]) if mantissa.len() == 8 => {
            Some(f64::from_be_bytes(mantissa.try_into().ok()?))
        }
        _ => None,
    }
    .filter(|value| value.is_finite())
    .map(Numeric::Float)
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "admitted thresholds are finite and nonnegative, and the integer difference is exact"
)]
pub(super) fn outside_deadband(old: &[u8], new: &[u8], threshold: f64) -> bool {
    match (numeric(old), numeric(new)) {
        (Some(Numeric::Integer(old)), Some(Numeric::Integer(new))) => {
            old.abs_diff(new) > threshold as u128
        }
        (Some(Numeric::Float(old)), Some(Numeric::Float(new))) => (new - old).abs() > threshold,
        _ => old != new,
    }
}

#[cfg(test)]
#[test]
fn deadband_retains_integer_precision_across_the_full_wire_range() {
    let encode = |value: Data<'_>| {
        let mut bytes = Vec::new();
        openiec61850_mms::data::encode_data(&value, &mut bytes).unwrap();
        bytes
    };
    let old = encode(Data::Unsigned(u64::MAX - 1));
    let new = encode(Data::Unsigned(u64::MAX));
    assert!(outside_deadband(&old, &new, 0.5));
    assert!(!outside_deadband(&old, &new, 1.0));
    let old = encode(Data::Integer(i64::MIN));
    let new = encode(Data::Integer(i64::MAX));
    assert!(outside_deadband(&old, &new, 18_446_744_073_709_549_568.0));
    assert!(!outside_deadband(&old, &new, 18_446_744_073_709_551_616.0));
}
