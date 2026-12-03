//! Trigger policy follows the materialized DA/SDO shape, never a guessed member name.
use super::{Data, DataAttribute, DataObjectMember, SclModelError, TypeModel};
use alloc::vec::Vec;
use openiec61850_scl::type_model::DataObjectType;

pub(super) fn attribute_policy(value: &Data<'_>, attribute: &DataAttribute) -> Data<'static> {
    crate::fixed_model::events::mask_shape(
        value,
        crate::fixed_model::events::policy_bits(attribute.trigger_options),
    )
}

pub(super) fn object_policy(
    types: &TypeModel,
    object: &DataObjectType,
    fc: &str,
    value: &Data<'_>,
) -> Result<Data<'static>, SclModelError> {
    if let Data::Array(values) = value {
        return values
            .iter()
            .map(|v| object_policy(types, object, fc, v))
            .collect::<Result<Vec<_>, _>>()
            .map(Data::Array);
    }
    let Data::Structure(values) = value else {
        return Err(SclModelError::UnsupportedShape(object.id.clone()));
    };
    let mut policies = Vec::new();
    for member in &object.members {
        match member {
            DataObjectMember::Attribute(attribute)
                if attribute.functional_constraint.as_deref() == Some(fc) =>
            {
                let value = values
                    .get(policies.len())
                    .ok_or_else(|| SclModelError::UnsupportedShape(attribute.name.clone()))?;
                policies.push(attribute_policy(value, attribute));
            }
            DataObjectMember::Structured(reference, _) => {
                let nested = types
                    .data_object_types
                    .iter()
                    .find(|t| t.id == reference.type_id)
                    .ok_or_else(|| SclModelError::UnsupportedShape(reference.name.clone()))?;
                if has_fc(types, nested, fc) {
                    let value = values
                        .get(policies.len())
                        .ok_or_else(|| SclModelError::UnsupportedShape(reference.name.clone()))?;
                    policies.push(object_policy(types, nested, fc, value)?);
                }
            }
            DataObjectMember::Attribute(_) => {}
        }
    }
    if policies.len() != values.len() {
        return Err(SclModelError::UnsupportedShape(object.id.clone()));
    }
    Ok(Data::Structure(policies))
}
fn has_fc(types: &TypeModel, object: &DataObjectType, fc: &str) -> bool {
    object.members.iter().any(|member| match member {
        DataObjectMember::Attribute(a) => a.functional_constraint.as_deref() == Some(fc),
        DataObjectMember::Structured(r, _) => types
            .data_object_types
            .iter()
            .find(|t| t.id == r.type_id)
            .is_some_and(|t| has_fc(types, t, fc)),
    })
}
