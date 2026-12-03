//! SDO arrays preserve array-of-structure shape separately for each functional constraint.
use super::{
    DataObjectInstance, DataObjectMember, FixedModelError, FixedModelLimits, FixedVariable,
    MaterializedData, PathComponent, SclModelError, TypeDescription, TypeModel, attribute_data,
    claim_value, encode_data, path_text, type_metadata,
};
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::type_description::TypeComponent;
use openiec61850_scl::type_model::DataObjectType;

fn check_element_type(
    common: &mut Option<TypeDescription>,
    kind: TypeDescription,
    path: &[PathComponent],
) -> Result<(), SclModelError> {
    match common {
        None => *common = Some(kind),
        Some(expected) if *expected != kind => {
            return Err(SclModelError::UnsupportedShape(format!(
                "nonuniform SDO array element at {}",
                path_text(path)
            )));
        }
        Some(_) => {}
    }
    Ok(())
}

fn constraints(
    types: &TypeModel,
    object: &DataObjectType,
    depth: usize,
    output: &mut BTreeSet<String>,
) -> Result<(), SclModelError> {
    if depth > 32 {
        return Err(SclModelError::UnsupportedShape(object.id.clone()));
    }
    for member in &object.members {
        match member {
            DataObjectMember::Attribute(attribute) => {
                if let Some(fc) = &attribute.functional_constraint {
                    output.insert(fc.clone());
                }
            }
            DataObjectMember::Structured(reference, _) => {
                let nested = types
                    .data_object_types
                    .iter()
                    .find(|t| t.id == reference.type_id)
                    .ok_or_else(|| SclModelError::UnsupportedShape(reference.name.clone()))?;
                constraints(types, nested, depth + 1, output)?;
            }
        }
    }
    Ok(())
}
#[allow(
    clippy::too_many_arguments,
    reason = "bounded SCL materialization state and output"
)]
pub(super) fn append(
    types: &TypeModel,
    instance: Option<&DataObjectInstance>,
    object: &DataObjectType,
    count: u32,
    domain: &str,
    node: &str,
    names: &[String],
    path: &mut Vec<PathComponent>,
    variables: &mut Vec<FixedVariable>,
    descriptions: &mut Vec<super::SclDeclaration>,
    limits: FixedModelLimits,
    setting_group: Option<u32>,
) -> Result<(), SclModelError> {
    let mut fcs = BTreeSet::new();
    constraints(types, object, 0, &mut fcs)?;
    let name = names
        .last()
        .ok_or_else(|| SclModelError::UnsupportedShape("SDO array path".into()))?;
    for fc in fcs {
        if setting_group.is_some() && !matches!(fc.as_str(), "SG" | "SE") {
            continue;
        }
        if variables.len() >= limits.max_variables {
            return Err(SclModelError::Fixed(FixedModelError::ResourceLimit(
                "variable",
            )));
        }
        let mut remaining = openiec61850_mms::data::DataLimits::default().max_values;
        claim_value(&mut remaining, path)?;
        if count as usize > remaining {
            return Err(SclModelError::UnsupportedShape(name.clone()));
        }
        let mut values = Vec::new();
        let mut description = None;
        for index in 0..count {
            path.push(PathComponent {
                name: name.clone(),
                index: Some(index),
            });
            let element = materialize(
                types,
                instance,
                object,
                &fc,
                path,
                &mut remaining,
                limits,
                setting_group,
            )?;
            let Some((value, kind)) = element else {
                return Err(SclModelError::UnsupportedShape(name.clone()));
            };
            check_element_type(&mut description, kind, path)?;
            path.pop();
            values.push(value);
        }
        let value = MaterializedData::Array(values);
        let mut encoded_value = Vec::new();
        encode_data(&value.as_data(), &mut encoded_value)
            .map_err(|_| SclModelError::InvalidValue(names.join("$")))?;
        variables.push(FixedVariable {
            domain: domain.as_bytes().to_vec(),
            item: format!("{node}${fc}${}", names.join("$")).into_bytes(),
            encoded_value,
        });
        let kind = TypeDescription::Array {
            count,
            element: Box::new(
                description.ok_or_else(|| SclModelError::UnsupportedShape(name.clone()))?,
            ),
        };
        let policy = super::triggers::object_policy(types, object, &fc, &value.as_data())?;
        let rule = super::enum_rule::Declaration::Object(object).rule(types, &kind)?;
        descriptions.push((kind, policy, rule));
    }
    Ok(())
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "recursive object data and declared schema share one budget"
)]
fn materialize<'a>(
    types: &'a TypeModel,
    instance: Option<&'a DataObjectInstance>,
    object: &'a DataObjectType,
    fc: &str,
    path: &mut Vec<PathComponent>,
    remaining: &mut usize,
    limits: FixedModelLimits,
    setting_group: Option<u32>,
) -> Result<Option<(MaterializedData<'a>, TypeDescription)>, SclModelError> {
    if path.len() > 32 {
        return Err(SclModelError::UnsupportedShape(path_text(path)));
    }
    let mut values = Vec::new();
    let mut components = Vec::new();
    for member in &object.members {
        match member {
            DataObjectMember::Attribute(attribute)
                if attribute.functional_constraint.as_deref() == Some(fc) =>
            {
                path.push(PathComponent {
                    name: attribute.name.clone(),
                    index: None,
                });
                let description =
                    type_metadata::describe(types, attribute, instance, path, limits)?;
                let value = attribute_data(
                    types,
                    attribute,
                    &description,
                    instance,
                    path,
                    remaining,
                    setting_group,
                )?;
                path.pop();
                values.push(value);
                components.push(TypeComponent {
                    name: Some(attribute.name.as_bytes().to_vec()),
                    description,
                });
            }
            DataObjectMember::Structured(reference, count) => {
                let nested = types
                    .data_object_types
                    .iter()
                    .find(|t| t.id == reference.type_id)
                    .ok_or_else(|| SclModelError::UnsupportedShape(reference.name.clone()))?;
                let count =
                    instance.map_or(*count, |o| o.member_count(path, &reference.name, *count));
                if count == 0 {
                    path.push(PathComponent {
                        name: reference.name.clone(),
                        index: None,
                    });
                    let child = materialize(
                        types,
                        instance,
                        nested,
                        fc,
                        path,
                        remaining,
                        limits,
                        setting_group,
                    )?;
                    path.pop();
                    if let Some((value, kind)) = child {
                        values.push(value);
                        components.push(TypeComponent {
                            name: Some(reference.name.as_bytes().to_vec()),
                            description: kind,
                        });
                    }
                } else {
                    let mut elements = Vec::new();
                    let mut description = None;
                    for index in 0..count {
                        path.push(PathComponent {
                            name: reference.name.clone(),
                            index: Some(index),
                        });
                        let child = materialize(
                            types,
                            instance,
                            nested,
                            fc,
                            path,
                            remaining,
                            limits,
                            setting_group,
                        )?;
                        if let Some((value, kind)) = child {
                            if description.is_none() {
                                // Only a projected array consumes the budget for this FC.
                                // Its first element has already been charged.
                                if (count - 1) as usize > *remaining {
                                    return Err(SclModelError::UnsupportedShape(
                                        reference.name.clone(),
                                    ));
                                }
                            }
                            check_element_type(&mut description, kind, path)?;
                            elements.push(value);
                        } else {
                            path.pop();
                            break;
                        }
                        path.pop();
                    }
                    if let Some(kind) = description {
                        claim_value(remaining, path)?;
                        values.push(MaterializedData::Array(elements));
                        components.push(TypeComponent {
                            name: Some(reference.name.as_bytes().to_vec()),
                            description: TypeDescription::Array {
                                count,
                                element: Box::new(kind),
                            },
                        });
                    }
                }
            }
            DataObjectMember::Attribute(_) => {}
        }
    }
    if values.is_empty() {
        return Ok(None);
    }
    claim_value(remaining, path)?;
    Ok(Some((
        MaterializedData::Structure(values),
        TypeDescription::Structure(components),
    )))
}
