//! One bounded offline projection; all actual CO resolution is the original caller resolver.
use super::{
    Attribute, CallerControlPlan, CallerControlPlanError, CallerControlPlanLimits, FixedMmsModel,
};
use alloc::{string::String, vec, vec::Vec};
use openiec61850_mms::{
    server::{
        CallerMmsModel, CallerMmsModelLimits, CallerMmsValue, CallerMmsVariable,
        control_service::{
            ControlBinding, ControlBindingPlan, ControlBindingPlanAttribute, ControlBindingRole,
        },
    },
    variable_access::{
        ObjectName,
        type_description::{decode_type_borrowed, encode_type},
    },
};
fn budget(total: &mut usize, size: usize, maximum: usize) -> Result<(), CallerControlPlanError> {
    *total = total
        .checked_add(size)
        .filter(|n| *n <= maximum)
        .ok_or(CallerControlPlanError::Limits)?;
    Ok(())
}
impl FixedMmsModel {
    /// Export a control's original full declarations/configuration without attaching a handler.
    /// Uses one bounded temporary offline caller view and the original ControlBinding resolver;
    /// this is not another runtime server or a second FC/CO mapper. Source values are used only
    /// to check construction, then discarded. The view enforces raw CO write protection locally;
    /// original owned-model permissions are neither exported nor certified. The real caller
    /// target must explicitly protect every bound row. No source model/session mutation occurs.
    /// # Errors
    /// Original row/value/type/configuration/ref topology or source/export budget refused.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep bounded offline source view and immutable plan publication in one transaction"
    )]
    pub fn caller_control_plan(
        &self,
        reference: &str,
        limits: CallerControlPlanLimits,
    ) -> Result<CallerControlPlan, CallerControlPlanError> {
        if limits.maximum_source_variables == 0
            || self.variables.len() > limits.maximum_source_variables
            || limits.maximum_source_bytes == 0
        {
            return Err(CallerControlPlanError::Limits);
        }
        let (domain, item) = reference
            .split_once('/')
            .filter(|(d, i)| !d.is_empty() && !i.is_empty() && !i.contains('/'))
            .ok_or(CallerControlPlanError::Limits)?;
        let mut total = 0;
        let mut values = Vec::new();
        let mut schemas = Vec::new();
        for (index, (row, schema)) in self.variables.iter().zip(&self.variable_types).enumerate() {
            for size in [row.domain.len(), row.item.len(), row.encoded_value.len()] {
                budget(&mut total, size, limits.maximum_source_bytes)?;
            }
            let encoded = if let Some(schema) = schema {
                let mut bytes = Vec::new();
                let mut types = limits.binding.service.types;
                types.max_pdu_size = types.max_pdu_size.min(limits.maximum_source_bytes - total);
                encode_type(schema, types, &mut bytes)?;
                budget(&mut total, bytes.len(), limits.maximum_source_bytes)?;
                Some(bytes)
            } else {
                None
            };
            if row.encoded_value.is_empty() {
                return Err(CallerControlPlanError::Source { index });
            }
            schemas.push(encoded);
            values.push(row.encoded_value.clone());
        }
        let mut rows = self
            .variables
            .iter()
            .zip(values.iter_mut())
            .zip(&schemas)
            .enumerate()
            .map(|(index, ((row, bytes), schema))| {
                let schema = schema
                    .as_deref()
                    .map(|bytes| decode_type_borrowed(bytes, limits.binding.service.types))
                    .transpose()?;
                let length = bytes.len();
                let value = CallerMmsValue::attach(
                    bytes,
                    length,
                    schema,
                    limits.binding.service.variables.data,
                    limits.binding.service.types,
                )
                .map_err(|_| CallerControlPlanError::Source { index })?;
                Ok(CallerMmsVariable::new(
                    ObjectName::DomainSpecific {
                        domain_id: &row.domain,
                        item_id: &row.item,
                    },
                    value,
                    false,
                ))
            })
            .collect::<Result<Vec<_>, CallerControlPlanError>>()?;
        let view = CallerMmsModel::attach(
            &mut rows,
            CallerMmsModelLimits {
                max_variables: limits.maximum_source_variables,
                max_identifier_length: limits.binding.service.types.max_identifier_length,
                ..CallerMmsModelLimits::default()
            },
        )
        .map_err(|_| CallerControlPlanError::Limits)?;
        budget(&mut total, reference.len(), limits.maximum_source_bytes)?;
        let mut reference_bytes = vec![0; reference.len()];
        let (binding, mode) = ControlBinding::from_model(
            &view,
            ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: item.as_bytes(),
            },
            &mut reference_bytes,
            limits.binding.service,
        )
        .map_err(|e| CallerControlPlanError::Binding(e.into()))?;
        let declarations = [
            (ControlBindingRole::Operate, Some(binding.oper)),
            (ControlBindingRole::Model, Some(binding.model)),
            (ControlBindingRole::Select, binding.sbo),
            (ControlBindingRole::SelectWithValue, binding.sbow),
            (ControlBindingRole::Cancel, binding.cancel),
        ];
        let mut attributes = Vec::new();
        for (role, name) in declarations {
            let Some(name) = name else { continue };
            let index = self.position(name).ok_or(CallerControlPlanError::Limits)?;
            let schema = schemas[index]
                .as_ref()
                .ok_or(CallerControlPlanError::Source { index })?;
            let row = &self.variables[index];
            for size in [row.domain.len(), row.item.len(), schema.len()] {
                budget(&mut total, size, limits.maximum_source_bytes)?;
            }
            attributes.push(Attribute {
                role,
                domain: row.domain.clone(),
                item: row.item.clone(),
                schema: schema.clone(),
            });
        }
        let plan = CallerControlPlan {
            reference: String::from(reference),
            mode,
            attributes,
            limits: limits.binding,
        };
        let mut declaration_rows = [ControlBindingPlanAttribute {
            role: ControlBindingRole::Operate,
            name: ObjectName::VmdSpecific(b"unused"),
            encoded_type: &[],
        }; 4];
        for (target, source) in declaration_rows.iter_mut().zip(plan.attributes()) {
            *target = source;
        }
        ControlBindingPlan::attach(
            &declaration_rows[..plan.attributes.len()],
            mode,
            limits.binding,
        )?;
        Ok(plan)
    }
}
